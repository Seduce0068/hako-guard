use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hako_guard::budget::BudgetGuard;
use hako_guard::runner::{self, RunRequest};

struct TempLayout {
    base: PathBuf,
}

impl TempLayout {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hako-m19-{}-{}", std::process::id(), nanos));
        fs::create_dir_all(&base).unwrap();
        Self { base }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.base.join(name)
    }
}

impl Drop for TempLayout {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn budget(tmp: &TempLayout) -> BudgetGuard {
    BudgetGuard::load_or_new(&tmp.path("budget.state"), 100, 10_000)
}

#[test]
fn secret_env_is_not_passed_but_allow_env_can_pass_explicit_key() {
    let key_secret = "HAKO_TEST_SECRET_TOKEN";
    let key_allowed = "HAKO_TEST_ALLOWED";
    // SAFETY: test-only process env mutation; key names are unique to this test.
    unsafe {
        std::env::set_var(key_secret, "TOPSECRET_VALUE");
        std::env::set_var(key_allowed, "ALLOWED_VALUE");
    }

    let tmp = TempLayout::new();
    let ws = tmp.path("ws");
    fs::create_dir_all(&ws).unwrap();
    let mut budget = budget(&tmp);

    let req = RunRequest::new(vec![
        "sh".to_string(),
        "-c".to_string(),
        "printenv HAKO_TEST_SECRET_TOKEN || true; echo ---; printenv HAKO_TEST_ALLOWED || true"
            .to_string(),
    ])
    .with_workspace(&ws)
    .with_timeout(Duration::from_secs(5))
    .with_allow_env(vec![key_allowed.to_string()]);

    let report = runner::run_governed(&req, &mut budget).unwrap();
    assert!(report.is_success());
    assert!(!report.stdout.contains("TOPSECRET_VALUE"));
    assert!(report.stdout.contains("ALLOWED_VALUE"));
    assert!(report.blocked_env_keys.iter().any(|k| k == key_secret));
    assert!(report.allowed_env_keys.iter().any(|k| k == key_allowed));
    assert!(!report.allowed_env_keys.iter().any(|k| k == key_secret));

    unsafe {
        std::env::remove_var(key_secret);
        std::env::remove_var(key_allowed);
    }
}

#[test]
fn output_is_capped_and_truncated_flag_set() {
    let tmp = TempLayout::new();
    let ws = tmp.path("ws2");
    fs::create_dir_all(&ws).unwrap();
    let mut budget = budget(&tmp);

    let req = RunRequest::new(vec![
        "sh".to_string(),
        "-c".to_string(),
        "yes A | head -c 5000".to_string(),
    ])
    .with_workspace(&ws)
    .with_timeout(Duration::from_secs(5))
    .with_max_output_bytes(128);

    let report = runner::run_governed(&req, &mut budget).unwrap();
    assert!(report.is_success());
    assert!(report.stdout_truncated);
    assert!(report.stdout.contains("...[truncated]..."));
    assert!(report.stdout.len() < 300);
}

#[test]
fn output_redaction_still_applies() {
    let tmp = TempLayout::new();
    let ws = tmp.path("ws3");
    fs::create_dir_all(&ws).unwrap();
    let mut budget = budget(&tmp);

    let req = RunRequest::new(vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo 'token=ghp_abcdefghijklmnopqrstuvwxyz123456'".to_string(),
    ])
    .with_workspace(&ws)
    .with_timeout(Duration::from_secs(5));

    let report = runner::run_governed(&req, &mut budget).unwrap();
    assert!(report.is_success());
    assert!(!report
        .stdout
        .contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));
    assert!(
        report.stdout.contains("[REDACTED]") || report.stdout.to_lowercase().contains("redacted")
    );
}
