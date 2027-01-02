//! ガード・予算・監査・スナップショットを統合した実行オーケストレーション。

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::budget::{BudgetGuard, BudgetStatus};
use crate::escape_hatch::redact_diagnostic_log;
use crate::guard::detect_secret;
use crate::snapshot;

/// `DEFAULT_TIMEOUT_SECS` 定数。
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// `DEFAULT_MAX_OUTPUT_BYTES` 定数。
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// `DEFAULT_MAX_CHANGED_FILE_BYTES` 定数。
pub const DEFAULT_MAX_CHANGED_FILE_BYTES: u64 = 1024 * 1024;
/// `ESTOP_MARKER_FILE` 定数。
pub const ESTOP_MARKER_FILE: &str = ".hako-estop";

const DEFAULT_SAFE_ENV_KEYS: &[&str] = &[
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "TMP", "TEMP", "USER",
    "LOGNAME", "SHELL", "TZ", "PWD",
];

/// 既存仕様名との整合のための別名。
pub type BudgetTracker = BudgetGuard;

/// スナップショット保存先をまとめた薄いラッパー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotStore {
    root: PathBuf,
}

impl SnapshotStore {
    /// `new` を処理する。
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `from_workspace` を処理する。
    pub fn from_workspace(workspace: &Path) -> Self {
        Self::new(workspace.join(".hako-snapshots"))
    }

    /// `root` を処理する。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `create` を処理する。
    pub fn create(&self, workspace: &Path) -> io::Result<snapshot::SnapshotRecord> {
        snapshot::create_snapshot(workspace, &self.root)
    }

    /// `restore` を処理する。
    pub fn restore(&self, snapshot_dir: &Path, workspace: &Path) -> io::Result<usize> {
        snapshot::restore_snapshot(snapshot_dir, workspace)
    }

    /// `diff` を処理する。
    pub fn diff(
        &self,
        snapshot_dir: &Path,
        workspace: &Path,
    ) -> io::Result<snapshot::SnapshotDiff> {
        snapshot::diff_workspace_against_snapshot(snapshot_dir, workspace)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `RunRequest` 構造体。
pub struct RunRequest {
    pub command: Vec<String>,
    pub workspace: Option<PathBuf>,
    pub timeout: Duration,
    pub auto_rollback: bool,
    pub max_output_bytes: usize,
    pub max_changed_file_bytes: u64,
    pub estimated_yen: u32,
    pub allow_env: Vec<String>,
}

impl RunRequest {
    /// `new` を処理する。
    pub fn new(command: Vec<String>) -> Self {
        Self {
            command,
            workspace: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            auto_rollback: false,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_changed_file_bytes: DEFAULT_MAX_CHANGED_FILE_BYTES,
            estimated_yen: 0,
            allow_env: Vec::new(),
        }
    }

    /// `with_workspace` を処理する。
    pub fn with_workspace(mut self, workspace: impl Into<PathBuf>) -> Self {
        self.workspace = Some(workspace.into());
        self
    }

    /// `with_timeout` を処理する。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `with_auto_rollback` を処理する。
    pub fn with_auto_rollback(mut self, auto_rollback: bool) -> Self {
        self.auto_rollback = auto_rollback;
        self
    }

    /// `with_estimated_yen` を処理する。
    pub fn with_estimated_yen(mut self, estimated_yen: u32) -> Self {
        self.estimated_yen = estimated_yen;
        self
    }

    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    pub fn with_allow_env(mut self, allow_env: Vec<String>) -> Self {
        self.allow_env = allow_env;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// `RunOutcome` 列挙型。
pub enum RunOutcome {
    Completed,
    Denied,
    TimedOut,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `RunReport` 構造体。
pub struct RunReport {
    pub outcome: RunOutcome,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub estop_blocked: bool,
    pub budget_blocked: bool,
    pub snapshot_id: Option<String>,
    pub rollback_performed: bool,
    pub inspection_passed: bool,
    pub violations: Vec<String>,
    pub changed_files: Vec<String>,
    pub duration_ms: u128,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub allowed_env_keys: Vec<String>,
    pub blocked_env_keys: Vec<String>,
}

impl RunReport {
    fn denied(message: impl Into<String>) -> Self {
        Self {
            outcome: RunOutcome::Denied,
            exit_code: None,
            stdout: String::new(),
            stderr: message.into(),
            timed_out: false,
            estop_blocked: false,
            budget_blocked: false,
            snapshot_id: None,
            rollback_performed: false,
            inspection_passed: false,
            violations: Vec::new(),
            changed_files: Vec::new(),
            duration_ms: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            allowed_env_keys: Vec::new(),
            blocked_env_keys: Vec::new(),
        }
    }

    /// `is_success` を処理する。
    pub fn is_success(&self) -> bool {
        self.outcome == RunOutcome::Completed && self.exit_code == Some(0) && self.inspection_passed
    }
}

#[derive(Debug)]
/// `RunError` 列挙型。
pub enum RunError {
    Io(io::Error),
    Invalid(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Io(err) => write!(f, "入出力エラー: {}", err),
            RunError::Invalid(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for RunError {}

impl From<io::Error> for RunError {
    fn from(value: io::Error) -> Self {
        RunError::Io(value)
    }
}

/// `estop_marker_path` を処理する。
pub fn estop_marker_path(workspace: &Path) -> PathBuf {
    workspace.join(ESTOP_MARKER_FILE)
}

/// `is_estop_active` を処理する。
pub fn is_estop_active(workspace: Option<&Path>) -> bool {
    let marker = match workspace {
        Some(ws) => estop_marker_path(ws),
        None => PathBuf::from(ESTOP_MARKER_FILE),
    };
    marker.exists()
}

/// `run_governed` を処理する。
pub fn run_governed(request: &RunRequest, budget: &mut BudgetGuard) -> Result<RunReport, RunError> {
    run_governed_with_estop(
        request,
        budget,
        is_estop_active(request.workspace.as_deref()),
    )
}

/// `run_governed_with_estop` を処理する。
pub fn run_governed_with_estop(
    request: &RunRequest,
    budget: &mut BudgetGuard,
    estop_active: bool,
) -> Result<RunReport, RunError> {
    let started = Instant::now();
    if request.command.is_empty() {
        return Err(RunError::Invalid(
            "実行するコマンドを指定してください。".to_string(),
        ));
    }
    if request.timeout.is_zero() {
        return Err(RunError::Invalid(
            "タイムアウトは 1 秒以上を指定してください。".to_string(),
        ));
    }

    if estop_active {
        let mut report = RunReport::denied("E-STOP が有効なため、コマンド実行を拒否しました。");
        report.estop_blocked = true;
        report.duration_ms = started.elapsed().as_millis();
        return Ok(report);
    }

    match budget.check(request.estimated_yen) {
        BudgetStatus::Allowed { .. } => {}
        BudgetStatus::Exhausted { reason } => {
            let mut report = RunReport::denied(format!(
                "予算上限のためコマンド実行を拒否しました: {}",
                reason
            ));
            report.budget_blocked = true;
            report.violations.push(reason);
            report.duration_ms = started.elapsed().as_millis();
            return Ok(report);
        }
    }

    let mut snapshot_record = None;
    if let Some(workspace) = request.workspace.as_ref() {
        fs::create_dir_all(workspace)?;
        let store = SnapshotStore::from_workspace(workspace);
        let record = store.create(workspace)?;
        snapshot_record = Some(record);
    }

    let env_plan = build_env_plan(&request.allow_env);
    let execution = execute_with_timeout(request, &env_plan)?;
    let raw_stdout = execution.stdout.clone();
    let raw_stderr = execution.stderr.clone();
    let masked_stdout = redact_diagnostic_log(&apply_truncation_notice(
        execution.stdout,
        execution.stdout_truncated,
    ));
    let masked_stderr = redact_diagnostic_log(&apply_truncation_notice(
        execution.stderr,
        execution.stderr_truncated,
    ));

    let mut violations = Vec::new();
    let mut changed_files = Vec::new();
    let mut inspection_passed = true;

    if execution.timed_out {
        violations.push("コマンドがタイムアウトしたため強制終了しました。".to_string());
        inspection_passed = false;
    }

    if let (Some(workspace), Some(record)) = (request.workspace.as_ref(), snapshot_record.as_ref())
    {
        let diff = snapshot::diff_workspace_against_snapshot(&record.path, workspace)?;
        changed_files = collect_changed_paths(&diff);
        let mut inspection_violations =
            inspect_workspace_changes(workspace, &diff, request.max_changed_file_bytes)?;
        if !inspection_violations.is_empty() {
            inspection_passed = false;
            violations.append(&mut inspection_violations);
        }
    } else {
        // ワークスペース未指定時は出力側の秘密漏えいのみを最低限チェックする。
        let output_scan = format!("{}\n{}", raw_stdout, raw_stderr);
        if let Some(kind) = detect_secret(&output_scan) {
            inspection_passed = false;
            violations.push(format!(
                "出力に秘密情報（{}）が含まれる可能性があるため不合格です。",
                kind
            ));
        }
    }

    let mut rollback_performed = false;
    if request.auto_rollback {
        if let (Some(workspace), Some(record)) =
            (request.workspace.as_ref(), snapshot_record.as_ref())
        {
            if !inspection_passed || execution.timed_out {
                snapshot::restore_snapshot(&record.path, workspace)?;
                rollback_performed = true;
            }
        }
    }

    let exit_code = execution.status.and_then(|status| status.code());
    let completed_ok = !execution.timed_out && exit_code == Some(0) && inspection_passed;
    if completed_ok {
        budget.record_success(request.estimated_yen);
    }

    let outcome = if execution.timed_out {
        RunOutcome::TimedOut
    } else if !inspection_passed {
        RunOutcome::Failed
    } else {
        RunOutcome::Completed
    };

    Ok(RunReport {
        outcome,
        exit_code,
        stdout: masked_stdout,
        stderr: masked_stderr,
        timed_out: execution.timed_out,
        estop_blocked: false,
        budget_blocked: false,
        snapshot_id: snapshot_record.map(|record| record.id),
        rollback_performed,
        inspection_passed,
        violations,
        changed_files,
        duration_ms: started.elapsed().as_millis(),
        stdout_truncated: execution.stdout_truncated,
        stderr_truncated: execution.stderr_truncated,
        allowed_env_keys: env_plan.allowed_keys,
        blocked_env_keys: env_plan.blocked_keys,
    })
}
struct ExecutionOutput {
    status: Option<ExitStatus>,
    stdout: String,
    stderr: String,
    timed_out: bool,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnvPlan {
    allowed_keys: Vec<String>,
    blocked_keys: Vec<String>,
    vars: Vec<(String, String)>,
}

fn normalize_env_key(key: &str) -> String {
    key.trim().to_string()
}

fn is_default_safe_env_key(key: &str) -> bool {
    DEFAULT_SAFE_ENV_KEYS
        .iter()
        .any(|k| k.eq_ignore_ascii_case(key))
}

fn build_env_plan(explicit_allow: &[String]) -> EnvPlan {
    let explicit: BTreeSet<String> = explicit_allow
        .iter()
        .map(|k| normalize_env_key(k))
        .filter(|k| !k.is_empty())
        .collect();
    let mut allowed_keys: BTreeSet<String> = BTreeSet::new();
    let mut blocked_keys: BTreeSet<String> = BTreeSet::new();
    let mut vars: Vec<(String, String)> = Vec::new();
    for (key, value) in std::env::vars() {
        let key_norm = normalize_env_key(&key);
        if key_norm.is_empty() {
            continue;
        }
        let explicitly_allowed = explicit.iter().any(|k| k.eq_ignore_ascii_case(&key_norm));
        let allowed = explicitly_allowed || is_default_safe_env_key(&key_norm);
        if allowed {
            allowed_keys.insert(key_norm.clone());
            vars.push((key_norm, value));
        } else {
            blocked_keys.insert(key_norm);
        }
    }
    EnvPlan {
        allowed_keys: allowed_keys.into_iter().collect(),
        blocked_keys: blocked_keys.into_iter().collect(),
        vars,
    }
}

fn execute_with_timeout(
    request: &RunRequest,
    env_plan: &EnvPlan,
) -> Result<ExecutionOutput, RunError> {
    let program = &request.command[0];
    let args = &request.command[1..];
    let mut command = Command::new(program);
    command.args(args);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command.env_clear();
    for (k, v) in &env_plan.vars {
        command.env(k, v);
    }
    if let Some(workspace) = request.workspace.as_ref() {
        command.current_dir(workspace);
    }
    #[cfg(unix)]
    {
        command.process_group(0);
    }

    let mut child = command.spawn()?;
    let stdout_handle = child
        .stdout
        .take()
        .map(|r| spawn_reader(r, request.max_output_bytes));
    let stderr_handle = child
        .stderr
        .take()
        .map(|r| spawn_reader(r, request.max_output_bytes));

    let deadline = Instant::now() + request.timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            // タイムアウト時はプロセスグループごと終了し、回収まで行う。
            terminate_child_tree(&mut child, Duration::from_millis(200));
            // terminate 後に必ず回収してゾンビ化を防ぐ。
            let status = child.wait()?;
            break Some(status);
        }
        thread::sleep(Duration::from_millis(20));
    };

    let (stdout_bytes, stdout_truncated) = join_reader(stdout_handle)?;
    let (stderr_bytes, stderr_truncated) = join_reader(stderr_handle)?;

    Ok(ExecutionOutput {
        status,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
        stdout_truncated,
        stderr_truncated,
    })
}

/// タイムアウト/強制終了時に子プロセスツリーを安全に終了・回収する。
///
/// Unix では子プロセスを専用プロセスグループで起動している前提で、
/// まずグループへ `SIGTERM` を送り短い猶予時間だけ回収を待つ。
/// その後グループへ `SIGKILL` を送り、最後に直接の子ハンドルも kill する。
/// これにより孫プロセスが残る可能性を最小化する（best-effort、std のみ）。
///
/// 非 Unix では直接の子プロセス kill のみ行う（安全なコンパイル用フォールバック）。
fn terminate_child_tree(child: &mut std::process::Child, grace: Duration) {
    #[cfg(unix)]
    {
        let pid = child.id();
        // まずプロセスグループ全体へ穏当な終了要求を送る（孫プロセスも対象）。
        signal_process_group(pid, "-TERM");
        let grace_deadline = Instant::now() + grace;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(_) => break,
            }
            if Instant::now() >= grace_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        // まだ残っていればプロセスグループ全体を強制終了する。
        signal_process_group(pid, "-KILL");
    }
    let _ = child.kill();
    #[cfg(not(unix))]
    {
        let _ = grace;
    }
}

#[cfg(unix)]
fn signal_process_group(pid: u32, signal: &str) {
    // 負の PID はプロセスグループ宛て。外部コマンド失敗は best-effort で無視する。
    let _ = Command::new("kill")
        .args([signal, &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

type ReaderResult = io::Result<(Vec<u8>, bool)>;

fn spawn_reader<R>(mut reader: R, max_bytes: usize) -> thread::JoinHandle<ReaderResult>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len() < max_bytes {
                let remaining = max_bytes - buf.len();
                let take = remaining.min(n);
                buf.extend_from_slice(&chunk[..take]);
                if take < n {
                    truncated = true;
                }
            } else {
                truncated = true;
            }
        }
        Ok((buf, truncated))
    })
}

fn join_reader(
    handle: Option<thread::JoinHandle<ReaderResult>>,
) -> Result<(Vec<u8>, bool), RunError> {
    let Some(handle) = handle else {
        return Ok((Vec::new(), false));
    };
    match handle.join() {
        Ok(result) => Ok(result?),
        Err(_) => Err(RunError::Invalid(
            "出力読み取りスレッドの回収に失敗しました。".to_string(),
        )),
    }
}

fn apply_truncation_notice(text: String, truncated: bool) -> String {
    if !truncated {
        return text;
    }
    let mut out = text;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("...[truncated]...");
    out
}

fn collect_changed_paths(diff: &snapshot::SnapshotDiff) -> Vec<String> {
    let mut paths = Vec::new();
    for path in &diff.added {
        paths.push(path.to_string_lossy().to_string());
    }
    for path in &diff.modified {
        paths.push(path.to_string_lossy().to_string());
    }
    for path in &diff.deleted {
        paths.push(path.to_string_lossy().to_string());
    }
    paths.sort();
    paths.dedup();
    paths
}

fn inspect_workspace_changes(
    workspace: &Path,
    diff: &snapshot::SnapshotDiff,
    max_changed_file_bytes: u64,
) -> Result<Vec<String>, RunError> {
    let mut violations = Vec::new();

    for relative in diff.added.iter().chain(diff.modified.iter()) {
        let full = workspace.join(relative);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) => {
                violations.push(format!(
                    "変更ファイルを確認できませんでした: {} ({})",
                    relative.display(),
                    err
                ));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            violations.push(format!(
                "シンボリックリンクの変更は許可されません: {}",
                relative.display()
            ));
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > max_changed_file_bytes {
            violations.push(format!(
                "変更ファイルがサイズ上限を超えています: {} ({} bytes > {} bytes)",
                relative.display(),
                meta.len(),
                max_changed_file_bytes
            ));
            continue;
        }
        let bytes = match fs::read(&full) {
            Ok(bytes) => bytes,
            Err(err) => {
                violations.push(format!(
                    "変更ファイルを読み取れませんでした: {} ({})",
                    relative.display(),
                    err
                ));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        if let Some(kind) = detect_secret(&text) {
            violations.push(format!(
                "変更ファイルに秘密情報（{}）が含まれる可能性があります: {}",
                kind,
                relative.display()
            ));
        }
    }

    // 削除も変更として報告対象には含めるが、削除自体はここでは秘密スキャン対象外。
    Ok(violations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hako-guard-runner-{label}-{}-{}",
                std::process::id(),
                id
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

    fn budget_file(temp: &TempDir) -> PathBuf {
        temp.path().join("budget.txt")
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, content).expect("write file");
    }

    #[test]
    fn runs_command_and_collects_output() {
        let temp = TempDir::new("ok");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);

        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'hello-runner'".to_string(),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_secs(5));

        let report = run_governed(&request, &mut budget).expect("run");
        assert_eq!(report.outcome, RunOutcome::Completed);
        assert_eq!(report.exit_code, Some(0));
        assert!(!report.timed_out);
        assert!(report.inspection_passed);
        assert!(report.stdout.contains("hello-runner"));
        assert!(report.snapshot_id.is_some());
        assert_eq!(budget.runs_used(), 1);
    }

    #[test]
    fn denies_when_estop_is_active() {
        let temp = TempDir::new("estop");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        write_file(&ws.join(".hako-estop"), "stop");

        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);
        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo should-not-run > ran.txt".to_string(),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_secs(5));

        let report = run_governed(&request, &mut budget).expect("run");
        assert_eq!(report.outcome, RunOutcome::Denied);
        assert!(report.estop_blocked);
        assert!(!ws.join("ran.txt").exists());
        assert_eq!(budget.runs_used(), 0);
    }

    #[test]
    fn kills_timed_out_command() {
        let temp = TempDir::new("timeout");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);

        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 5".to_string(),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_millis(200));

        let started = Instant::now();
        let report = run_governed(&request, &mut budget).expect("run");
        let elapsed = started.elapsed();
        assert_eq!(report.outcome, RunOutcome::TimedOut);
        assert!(report.timed_out);
        assert!(!report.inspection_passed);
        assert!(elapsed < Duration::from_secs(3));
        assert_eq!(budget.runs_used(), 0);
    }

    #[test]
    fn masks_secret_in_output() {
        let temp = TempDir::new("mask");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);

        let secret = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz123456");
        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("printf '{}'", secret),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_secs(5));

        let report = run_governed(&request, &mut budget).expect("run");
        assert!(!report.stdout.contains(&secret));
        assert!(report.stdout.contains("[REDACTED]"));
    }

    #[test]
    fn auto_rollback_restores_workspace_on_violation() {
        let temp = TempDir::new("rollback");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        write_file(&ws.join("note.txt"), "before\n");
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);

        let secret = format!("AKIA{}", "0123456789ABCDEF");
        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "printf 'changed' > note.txt; printf '{}' > leaked.txt",
                secret
            ),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_secs(5))
        .with_auto_rollback(true);

        let report = run_governed(&request, &mut budget).expect("run");
        assert_eq!(report.outcome, RunOutcome::Failed);
        assert!(!report.inspection_passed);
        assert!(report.rollback_performed);
        assert_eq!(fs::read_to_string(ws.join("note.txt")).unwrap(), "before\n");
        assert!(!ws.join("leaked.txt").exists());
        assert_eq!(budget.runs_used(), 0);
    }

    #[test]
    fn denies_when_budget_exhausted() {
        let temp = TempDir::new("budget");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 0, 0);

        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo should-not-run > ran.txt".to_string(),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_secs(5));

        let report = run_governed(&request, &mut budget).expect("run");
        assert_eq!(report.outcome, RunOutcome::Denied);
        assert!(report.budget_blocked);
        assert!(!ws.join("ran.txt").exists());
    }

    #[test]
    fn normal_exit_completes_and_cleans_up() {
        let temp = TempDir::new("normal");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);

        let request = RunRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'ok' > out.txt".to_string(),
        ])
        .with_workspace(&ws)
        .with_timeout(Duration::from_secs(5));

        let report = run_governed(&request, &mut budget).expect("run");
        assert_eq!(report.outcome, RunOutcome::Completed);
        assert_eq!(report.exit_code, Some(0));
        assert!(!report.timed_out);
        assert!(report.inspection_passed);
        assert_eq!(fs::read_to_string(ws.join("out.txt")).unwrap(), "ok");
        assert_eq!(budget.runs_used(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_terminates_descendant_process_group() {
        use std::process::{Command, Stdio};
        use std::thread;

        let temp = TempDir::new("timeout-tree");
        let ws = temp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let pid_file = ws.join("grandchild.pid");
        let budget_path = budget_file(&temp);
        let mut budget = BudgetGuard::load_or_new(&budget_path, 10, 1000);

        // 子プロセスが孫プロセス(sleep)をバックグラウンド起動してから自身も待機する。
        // タイムアウト時はプロセスグループ全体が終了し、孫プロセスが残らないことを確認する。
        let script = format!("sleep 30 & echo $! > '{}'; wait", pid_file.display());
        let request = RunRequest::new(vec!["/bin/sh".to_string(), "-c".to_string(), script])
            .with_workspace(&ws)
            .with_timeout(Duration::from_millis(300));

        let started = Instant::now();
        let report = run_governed(&request, &mut budget).expect("run");
        let elapsed = started.elapsed();
        assert_eq!(report.outcome, RunOutcome::TimedOut);
        assert!(report.timed_out);
        assert!(!report.inspection_passed);
        assert!(elapsed < Duration::from_secs(5));
        assert_eq!(budget.runs_used(), 0);

        // 孫プロセスの PID が記録されるまで短く待つ。
        let mut grandchild_pid = String::new();
        for _ in 0..50 {
            if let Ok(content) = fs::read_to_string(&pid_file) {
                let trimmed = content.trim().to_string();
                if !trimmed.is_empty() {
                    grandchild_pid = trimmed;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !grandchild_pid.is_empty(),
            "grandchild pid file should be written"
        );

        // プロセスグループ終了が伝搬する猶予を与えてから生存確認する。
        let mut alive = true;
        for _ in 0..30 {
            let status = Command::new("kill")
                .args(["-0", grandchild_pid.trim()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("kill -0");
            if !status.success() {
                alive = false;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            !alive,
            "grandchild process should not survive timeout cleanup: pid={grandchild_pid}"
        );
    }
}
