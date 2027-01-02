use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "hako-guard-support-cli-{}-{}-{}-{}",
        name,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        n
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hako-guard"))
}

#[test]
fn support_bundle_cli_writes_redacted_json() {
    let dir = temp_dir("cli");
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join(".hako-audit")).unwrap();
    fs::write(ws.join(".hako-audit/audit.jsonl"),
        "{\"ts_unix\":1,\"event_kind\":\"run\",\"action\":\"cmd\",\"decision\":\"allow\",\"reason\":\"ok\",\"detail\":\"Authorization: Bearer secret123 token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 /home/alice/private\"}\n"
    ).unwrap();
    let out_path = dir.join("bundle.json");
    let out = bin()
        .args(["support-bundle", "--workspace"])
        .arg(&ws)
        .args(["--out"])
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = fs::read_to_string(&out_path).unwrap();
    assert!(json.contains("\"schema\": \"hako-guard.support-bundle.v1\""));
    assert!(!json.contains("secret123"));
    assert!(!json.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"));
    assert!(!json.contains("/home/alice/private"));
}

#[test]
fn support_bundle_handles_missing_data() {
    let dir = temp_dir("empty");
    let ws = dir.join("empty-ws"); // does not exist
    let out = bin()
        .args(["support-bundle", "--workspace"])
        .arg(&ws)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"schema\": \"hako-guard.support-bundle.v1\""));
    assert!(stdout.contains("\"exists\": false"));
}

#[cfg(unix)]
#[test]
fn support_bundle_refuses_symlink_out() {
    let dir = temp_dir("symlink");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let target = dir.join("target.txt");
    fs::write(&target, "keep").unwrap();
    let link = dir.join("out.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let out = bin()
        .args(["support-bundle", "--workspace"])
        .arg(&ws)
        .args(["--out"])
        .arg(&link)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("失敗")
            || stderr.contains("symlink")
            || stderr.contains("シンボリックリンク")
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
}
