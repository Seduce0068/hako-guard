use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "hako-guard-cliux-{}-{}-{}-{}",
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
fn help_shows_status_undo_and_japanese_hints() {
    let out = bin().arg("--help").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status"));
    assert!(stdout.contains("undo"));
    assert!(stdout.contains("ヒント"));
    assert!(stdout.contains("--lang ja"));
}

#[test]
fn status_shows_workspace_budget_snapshot_and_audit_summary() {
    let dir = temp_dir("status");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("hello.txt"), "hello").unwrap();

    // create snapshot so status has something to show
    let snap = bin().arg("snapshot").arg(&ws).output().unwrap();
    assert!(snap.status.success());

    let out = bin()
        .args(["status", "--workspace"])
        .arg(&ws)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("=== hako-guard status ==="));
    assert!(stdout.contains("ワークスペース:"));
    assert!(stdout.contains("予算"));
    assert!(stdout.contains("最新スナップショット:"));
    assert!(stdout.contains("次の一手"));
}

#[test]
fn undo_restores_latest_snapshot() {
    let dir = temp_dir("undo");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let file = ws.join("note.txt");
    fs::write(&file, "before").unwrap();

    let snap = bin().arg("snapshot").arg(&ws).output().unwrap();
    assert!(snap.status.success());

    // mutate workspace
    fs::write(&file, "after").unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "after");

    let out = bin()
        .args(["undo", "--workspace"])
        .arg(&ws)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Undo（完全復元）完了"));
    assert_eq!(fs::read_to_string(&file).unwrap(), "before");
}

#[test]
fn undo_without_snapshot_shows_hint() {
    let dir = temp_dir("undo-empty");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let out = bin()
        .args(["undo", "--workspace"])
        .arg(&ws)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("復元できるスナップショットがありません"));
    assert!(stderr.contains("ヒント"));
}

#[test]
fn unknown_command_shows_japanese_hint() {
    let out = bin().arg("wat").output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("不明なコマンドです"));
    assert!(stderr.contains("status"));
    assert!(stderr.contains("ヒント"));
}

#[test]
fn restore_missing_args_shows_hint() {
    let out = bin().arg("restore").output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("使い方"));
    assert!(stderr.contains("undo")); // hint points to undo
}
