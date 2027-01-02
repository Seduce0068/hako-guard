use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hako_guard::audit::{AuditEvent, AuditLog};
use hako_guard::budget::BudgetGuard;
use hako_guard::escape_hatch::redact_diagnostic_log;
use hako_guard::guard::{ActionKind, GuardDecision, PolicyGuard, SafetyPreset};
use hako_guard::runner::{self, RunOutcome, RunRequest};
use hako_guard::snapshot;
use hako_guard::ui::{self, HttpRequest};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hako-guard-e2e-{}-{}-{}-{}",
            label,
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hako-guard"))
}

fn run_bin(args: &[&str]) -> Output {
    bin().args(args).output().expect("run hako-guard binary")
}

fn stdout_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn combined_text(out: &Output) -> String {
    format!("{}\n{}", stdout_text(out), stderr_text(out))
}

fn fake_github_token() -> String {
    // Construct at runtime so secret scanners do not match a contiguous literal.
    let prefix = "ghp_";
    let suffix = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl";
    format!("{prefix}{suffix}")
}

fn fake_aws_access_key() -> String {
    let prefix = "AKIA";
    let suffix = "TESTTESTTESTTEST";
    format!("{prefix}{suffix}")
}

fn fake_stripe_key() -> String {
    let prefix = "sk_live_";
    let suffix = "1234567890abcdefghijklmn";
    format!("{prefix}{suffix}")
}

fn post_request(path: &str, body: &str, headers: Vec<(&str, &str)>) -> HttpRequest {
    HttpRequest {
        method: "POST".to_string(),
        path: path.to_string(),
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.to_string(),
    }
}

#[test]
fn path_traversal_and_symlink_escape_are_rejected() {
    let tmp = TempDir::new("path");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).expect("workspace");
    fs::write(ws.join("safe.txt"), "ok").expect("safe file");

    let outside = tmp.path().join("outside.txt");
    fs::write(&outside, "top-secret").expect("outside file");

    let guard = PolicyGuard::new(&ws, SafetyPreset::WorkspaceOnly);

    // Relative traversal must be rejected.
    let traversal = ws.join("../../etc/passwd");
    assert!(
        !guard.is_inside_workspace(&traversal),
        "traversal path must be rejected"
    );
    let read_decision = guard.evaluate(&ActionKind::ReadFile {
        path: traversal.clone(),
    });
    assert!(
        matches!(read_decision, GuardDecision::Deny { .. }),
        "read traversal must be denied: {:?}",
        read_decision
    );
    let write_decision = guard.evaluate(&ActionKind::WriteFile {
        path: traversal,
        content: "hello".to_string(),
    });
    assert!(
        matches!(write_decision, GuardDecision::Deny { .. }),
        "write traversal must be denied: {:?}",
        write_decision
    );

    // Absolute outside path must be rejected.
    assert!(!guard.is_inside_workspace(&outside));

    // Symlink escape inside workspace must not be treated as inside workspace.
    #[cfg(unix)]
    {
        use std::os::unix::fs as unix_fs;
        let link = ws.join("leak-link.txt");
        unix_fs::symlink(&outside, &link).expect("create symlink");
        assert!(
            !guard.is_inside_workspace(&link),
            "symlink escaping workspace must be rejected"
        );
        let denied = guard.evaluate(&ActionKind::ReadFile { path: link.clone() });
        assert!(
            matches!(denied, GuardDecision::Deny { .. }),
            "symlink read must be denied: {:?}",
            denied
        );

        // Snapshot create must not follow/copy symlink target content.
        let snap_root = ws.join(".hako-snapshots");
        let rec = snapshot::create_snapshot(&ws, &snap_root).expect("snapshot create");
        let copied_link = rec.path.join("leak-link.txt");
        assert!(
            !copied_link.exists(),
            "symlink must not be materialized in snapshot"
        );
        let copied_safe = rec.path.join("safe.txt");
        assert_eq!(fs::read_to_string(copied_safe).unwrap(), "ok");

        // Restore into a fresh workspace must not recreate the symlink escape.
        let restored_ws = tmp.path().join("restored");
        let restored_count = snapshot::restore_snapshot(&rec.path, &restored_ws).expect("restore");
        assert_eq!(restored_count, 1);
        assert!(!restored_ws.join("leak-link.txt").exists());
        assert_eq!(
            fs::read_to_string(restored_ws.join("safe.txt")).unwrap(),
            "ok"
        );

        // Symlinked snapshot dir must be rejected for restore/diff.
        let snap_link = tmp.path().join("snap-link");
        unix_fs::symlink(&rec.path, &snap_link).expect("symlink snapshot dir");
        let restore_err = snapshot::restore_snapshot(&snap_link, &tmp.path().join("ws2"))
            .expect_err("symlink snapshot dir must be rejected");
        let restore_msg = restore_err.to_string();
        assert!(
            restore_msg.contains("シンボリックリンク") || restore_msg.contains("フォルダ"),
            "unexpected restore error: {}",
            restore_msg
        );

        let diff_err = snapshot::diff_workspace_against_snapshot(&snap_link, &ws)
            .expect_err("symlink snapshot dir diff must be rejected");
        let diff_msg = diff_err.to_string();
        assert!(
            diff_msg.contains("シンボリックリンク") || diff_msg.contains("フォルダ"),
            "unexpected diff error: {}",
            diff_msg
        );
    }
}

#[test]
fn secrets_are_redacted_from_output_and_audit_logs() {
    let token = fake_github_token();
    let aws = fake_aws_access_key();
    let stripe = fake_stripe_key();

    let leaked = format!(
        "token={token} aws={aws} stripe={stripe} bearer=Authorization: Bearer abcdefghijklmnopqrstuvwxyz"
    );
    let redacted = redact_diagnostic_log(&leaked);
    assert!(!redacted.contains(&token), "github token must be redacted");
    assert!(!redacted.contains(&aws), "aws key must be redacted");
    assert!(!redacted.contains(&stripe), "stripe key must be redacted");
    assert!(
        redacted.contains("[REDACTED]"),
        "redacted marker missing: {redacted}"
    );

    // Audit log must not persist plaintext secrets.
    let tmp = TempDir::new("audit");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).expect("workspace");
    let log_path = ws.join(".hako-audit").join("audit.jsonl");
    let log = AuditLog::with_path(&ws, &log_path);
    let event = AuditEvent::new(
        "run.command",
        "run",
        "deny",
        format!("secret={token}"),
        format!("aws={aws} stripe={stripe}"),
    );
    log.append_event(&event).expect("append audit event");
    let raw = fs::read_to_string(&log_path).expect("read audit log");
    assert!(!raw.contains(&token), "audit log leaked github token");
    assert!(!raw.contains(&aws), "audit log leaked aws key");
    assert!(!raw.contains(&stripe), "audit log leaked stripe key");
    assert!(raw.contains("[REDACTED]"));

    // Runner redacts command output (stdout/stderr) before returning report.
    let tmp2 = TempDir::new("runner-redact");
    let ws2 = tmp2.path().join("ws");
    fs::create_dir_all(&ws2).expect("workspace");
    let mut budget = BudgetGuard::new(20, 500);
    let req = RunRequest::new(vec![
        "sh".to_string(),
        "-c".to_string(),
        format!("echo token={token}; echo aws={aws} 1>&2"),
    ])
    .with_workspace(&ws2)
    .with_timeout(Duration::from_secs(5));
    let report = runner::run_governed(&req, &mut budget).expect("run governed");
    assert!(
        !report.stdout.contains(&token),
        "stdout leaked token: {}",
        report.stdout
    );
    assert!(
        !report.stderr.contains(&aws),
        "stderr leaked aws key: {}",
        report.stderr
    );
    assert!(report.stdout.contains("[REDACTED]") || report.stderr.contains("[REDACTED]"));
}

#[test]
fn estop_and_budget_overrun_reject_without_executing_command() {
    // E-STOP: marker file present => run must be rejected and command must not execute.
    let tmp = TempDir::new("estop");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).expect("workspace");
    let marker = ws.join(".hako-estop");
    fs::write(&marker, "stop").expect("write estop marker");
    let side_effect = ws.join("should-not-exist.txt");

    let out = run_bin(&[
        "run",
        "--workspace",
        ws.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        "echo ran > should-not-exist.txt",
    ]);
    assert!(!out.status.success(), "estop run should fail");
    let combined = combined_text(&out);
    assert!(
        combined.contains("E-STOP") || combined.contains("拒否"),
        "output should mention E-STOP/denial: {combined}"
    );
    assert!(
        !side_effect.exists(),
        "command must not execute when E-STOP is active"
    );

    // Budget overrun: exhausted budget file => run must be rejected and command must not execute.
    let tmp2 = TempDir::new("budget");
    let ws2 = tmp2.path().join("ws");
    fs::create_dir_all(&ws2).expect("workspace");
    let exhausted = BudgetGuard::new(0, 0);
    exhausted
        .save(&ws2.join(".hako-budget.state"))
        .expect("save exhausted budget");
    let side_effect2 = ws2.join("should-not-run.txt");
    let out2 = run_bin(&[
        "run",
        "--workspace",
        ws2.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        "echo ran > should-not-run.txt",
    ]);
    assert!(!out2.status.success(), "budget-overrun run should fail");
    let combined2 = combined_text(&out2);
    assert!(
        combined2.contains("予算") || combined2.contains("拒否") || combined2.contains("上限"),
        "output should mention budget denial: {combined2}"
    );
    assert!(
        !side_effect2.exists(),
        "command must not execute when budget is exhausted"
    );
}

#[test]
fn timeout_forces_termination_and_auto_rollback_restores_workspace() {
    let tmp = TempDir::new("timeout");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).expect("workspace");
    let original = ws.join("original.txt");
    fs::write(&original, "before").expect("write original");

    let mut budget = BudgetGuard::new(20, 500);
    let req = RunRequest::new(vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo injected > injected.txt; sleep 5".to_string(),
    ])
    .with_workspace(&ws)
    .with_timeout(Duration::from_secs(1))
    .with_auto_rollback(true);

    let report = runner::run_governed(&req, &mut budget).expect("run governed");
    assert_eq!(report.outcome, RunOutcome::TimedOut);
    assert!(report.timed_out, "report must mark timeout");
    assert!(
        report.rollback_performed,
        "auto-rollback must run on timeout"
    );
    assert!(!report.inspection_passed, "timeout should fail inspection");

    // Workspace must be restored to snapshot state.
    assert_eq!(
        fs::read_to_string(&original).expect("original remains"),
        "before"
    );
    assert!(
        !ws.join("injected.txt").exists(),
        "injected file must be rolled back"
    );

    // Also verify via binary CLI.
    let tmp2 = TempDir::new("timeout-cli");
    let ws2 = tmp2.path().join("ws");
    fs::create_dir_all(&ws2).expect("workspace");
    fs::write(ws2.join("keep.txt"), "keep").expect("keep");
    let out = run_bin(&[
        "run",
        "--workspace",
        ws2.to_str().unwrap(),
        "--timeout",
        "1",
        "--auto-rollback",
        "--",
        "sh",
        "-c",
        "echo dirty > dirty.txt; sleep 5",
    ]);
    assert!(!out.status.success(), "timeout run should exit non-zero");
    let combined = combined_text(&out);
    assert!(
        combined.contains("タイムアウト") || combined.to_lowercase().contains("timeout"),
        "output should mention timeout: {combined}"
    );
    assert_eq!(fs::read_to_string(ws2.join("keep.txt")).unwrap(), "keep");
    assert!(
        !ws2.join("dirty.txt").exists(),
        "dirty file must be rolled back by CLI run"
    );
}

#[test]
fn local_ui_api_rejects_invalid_origin_and_missing_csrf_origin() {
    let tmp = TempDir::new("ui");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).expect("workspace");
    let state = ui::new_shared_state(&ws);

    let sensitive_paths = [
        ("/api/preset", r#"{"preset":"read_only"}"#),
        ("/api/estop", r#"{"active":true}"#),
        ("/api/recovery", r#"{"choice":"resume"}"#),
    ];

    for (path, body) in sensitive_paths {
        // Missing Origin header (CSRF-token/origin protection missing) => rejected.
        let missing_origin = post_request(
            path,
            body,
            vec![
                ("host", "127.0.0.1:18420"),
                ("content-type", "application/json"),
            ],
        );
        let resp = ui::handle_request(&missing_origin, &state);
        assert_eq!(
            resp.status, 403,
            "POST {path} without Origin must be rejected"
        );
        assert!(
            resp.body.contains("不正なオリジン"),
            "missing-origin rejection body should explain origin: {}",
            resp.body
        );

        // Invalid / foreign Origin => rejected.
        let foreign_origin = post_request(
            path,
            body,
            vec![
                ("host", "127.0.0.1:18420"),
                ("origin", "https://evil.example"),
                ("content-type", "application/json"),
            ],
        );
        let resp = ui::handle_request(&foreign_origin, &state);
        assert_eq!(
            resp.status, 403,
            "POST {path} with foreign Origin must be rejected"
        );

        // Invalid Host boundary => rejected.
        let foreign_host = post_request(
            path,
            body,
            vec![
                ("host", "evil.example"),
                ("origin", "http://127.0.0.1:18420"),
                ("content-type", "application/json"),
            ],
        );
        let resp = ui::handle_request(&foreign_host, &state);
        assert_eq!(
            resp.status, 403,
            "POST {path} with foreign Host must be rejected"
        );
    }

    // Control: valid local Origin+Host is accepted (not a 403 from boundary check).
    let ok = post_request(
        "/api/preset",
        r#"{"preset":"workspace_only"}"#,
        vec![
            ("host", "127.0.0.1:18420"),
            ("origin", "http://127.0.0.1:18420"),
            ("content-type", "application/json"),
        ],
    );
    let resp = ui::handle_request(&ok, &state);
    assert_eq!(
        resp.status, 200,
        "valid local POST should pass boundary check"
    );
}
