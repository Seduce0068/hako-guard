use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir {
    base: PathBuf,
}
impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hako-m20-{}-{}", std::process::id(), nanos));
        fs::create_dir_all(&base).unwrap();
        Self { base }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn budget_status_json_and_exit_code_on_exceeded() {
    let tmp = TempDir::new();
    let today = hako_guard::budget::today_date_key();

    let state = tmp.path("budget.state");
    // exceeded: 10/10 runs, 100/100 yen
    let content = format!(
        "date={}\nruns_used=10\nyen_used=100\ndaily_run_limit=10\ndaily_yen_limit=100\n",
        today
    );
    fs::write(&state, content).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_hako-guard"))
        .args([
            "budget",
            "status",
            "--file",
            state.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"alert_level\": \"exceeded\""));
    assert!(stdout.contains("\"usage_pct\": 100"));
    assert!(stdout.contains("\"runs_remaining\": 0"));

    // ok case
    let state2 = tmp.path("ok.state");
    let content2 = format!(
        "date={}\nruns_used=1\nyen_used=10\ndaily_run_limit=10\ndaily_yen_limit=100\n",
        today
    );
    fs::write(&state2, content2).unwrap();
    let out2 = Command::new(env!("CARGO_BIN_EXE_hako-guard"))
        .args([
            "budget",
            "status",
            "--file",
            state2.to_str().unwrap(),
            "--json",
            "--warn-pct",
            "80",
            "--critical-pct",
            "95",
        ])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("\"alert_level\": \"ok\""));
    assert!(stdout2.contains("\"warn_pct\": 80"));
}
