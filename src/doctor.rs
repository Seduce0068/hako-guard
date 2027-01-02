//! 環境セルフチェック（doctor）: ワークスペース/状態ディレクトリの
//! 権限・symlink境界・破損有無・書き込み可否を読み取り専用で診断する。

use std::fs;
use std::io;
use std::path::Path;

use crate::audit::AuditLog;
use crate::config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorLevel {
    Ok,
    Warn,
    Error,
}

impl DoctorLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorItem {
    pub level: DoctorLevel,
    pub code: String,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub items: Vec<DoctorItem>,
}

impl DoctorReport {
    pub fn has_error(&self) -> bool {
        self.items.iter().any(|i| i.level == DoctorLevel::Error)
    }
    pub fn has_warn(&self) -> bool {
        self.items.iter().any(|i| i.level == DoctorLevel::Warn)
    }
    pub fn exit_code(&self) -> i32 {
        if self.has_error() {
            1
        } else {
            0
        }
    }
}

fn push(
    items: &mut Vec<DoctorItem>,
    level: DoctorLevel,
    code: &str,
    path: Option<&Path>,
    message: impl Into<String>,
) {
    items.push(DoctorItem {
        level,
        code: code.to_string(),
        path: path.map(|p| p.display().to_string()),
        message: message.into(),
    });
}

fn is_symlink(path: &Path) -> io::Result<bool> {
    Ok(fs::symlink_metadata(path)?.file_type().is_symlink())
}

#[cfg(unix)]
fn mode(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o777)
}
#[cfg(not(unix))]
fn mode(_path: &Path) -> io::Result<u32> {
    Ok(0o600)
}

#[cfg(unix)]
fn is_writable_by_owner(path: &Path) -> io::Result<bool> {
    Ok((mode(path)? & 0o200) != 0)
}
#[cfg(not(unix))]
fn is_writable_by_owner(path: &Path) -> io::Result<bool> {
    Ok(!fs::metadata(path)?.permissions().readonly())
}

#[cfg(unix)]
fn has_group_or_other(path: &Path) -> io::Result<bool> {
    Ok((mode(path)? & 0o077) != 0)
}
#[cfg(not(unix))]
fn has_group_or_other(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

fn check_dir(items: &mut Vec<DoctorItem>, path: &Path, label: &str, require_private: bool) {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            push(
                items,
                DoctorLevel::Warn,
                "missing",
                Some(path),
                format!("{label} がありません（未初期化の可能性）"),
            );
        }
        Err(err) => {
            push(
                items,
                DoctorLevel::Error,
                "stat_error",
                Some(path),
                format!("{label} を確認できません: {err}"),
            );
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                push(
                    items,
                    DoctorLevel::Error,
                    "symlink",
                    Some(path),
                    format!("{label} が symlink です（境界逸脱防止のため拒否）"),
                );
                return;
            }
            if !meta.is_dir() {
                push(
                    items,
                    DoctorLevel::Error,
                    "not_dir",
                    Some(path),
                    format!("{label} がディレクトリではありません"),
                );
                return;
            }
            if require_private {
                match has_group_or_other(path) {
                    Ok(true) => push(
                        items,
                        DoctorLevel::Warn,
                        "perm_too_open",
                        Some(path),
                        format!("{label} の権限が緩すぎます（推奨 0700）"),
                    ),
                    Ok(false) => push(
                        items,
                        DoctorLevel::Ok,
                        "perm_ok",
                        Some(path),
                        format!("{label} の権限は適切です"),
                    ),
                    Err(err) => push(
                        items,
                        DoctorLevel::Warn,
                        "perm_unknown",
                        Some(path),
                        format!("{label} の権限を確認できません: {err}"),
                    ),
                }
            }
            match is_writable_by_owner(path) {
                Ok(true) => push(
                    items,
                    DoctorLevel::Ok,
                    "writable",
                    Some(path),
                    format!("{label} は書き込み可能です"),
                ),
                Ok(false) => push(
                    items,
                    DoctorLevel::Error,
                    "not_writable",
                    Some(path),
                    format!("{label} に書き込み権限がありません"),
                ),
                Err(err) => push(
                    items,
                    DoctorLevel::Error,
                    "perm_unknown",
                    Some(path),
                    format!("{label} の書き込み可否を確認できません: {err}"),
                ),
            }
        }
    }
}

fn check_file(
    items: &mut Vec<DoctorItem>,
    path: &Path,
    label: &str,
    require_private: bool,
    allow_missing: bool,
) {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let level = if allow_missing {
                DoctorLevel::Ok
            } else {
                DoctorLevel::Warn
            };
            let code = if allow_missing {
                "missing_ok"
            } else {
                "missing"
            };
            let msg = if allow_missing {
                format!("{label} は未作成です（初回実行時に作成されます）")
            } else {
                format!("{label} がありません")
            };
            push(items, level, code, Some(path), msg);
        }
        Err(err) => push(
            items,
            DoctorLevel::Error,
            "stat_error",
            Some(path),
            format!("{label} を確認できません: {err}"),
        ),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                push(
                    items,
                    DoctorLevel::Error,
                    "symlink",
                    Some(path),
                    format!("{label} が symlink です（拒否）"),
                );
                return;
            }
            if !meta.is_file() {
                push(
                    items,
                    DoctorLevel::Error,
                    "not_file",
                    Some(path),
                    format!("{label} が通常ファイルではありません"),
                );
                return;
            }
            if require_private {
                match has_group_or_other(path) {
                    Ok(true) => push(
                        items,
                        DoctorLevel::Warn,
                        "perm_too_open",
                        Some(path),
                        format!("{label} の権限が緩すぎます（推奨 0600）"),
                    ),
                    Ok(false) => push(
                        items,
                        DoctorLevel::Ok,
                        "perm_ok",
                        Some(path),
                        format!("{label} の権限は適切です"),
                    ),
                    Err(err) => push(
                        items,
                        DoctorLevel::Warn,
                        "perm_unknown",
                        Some(path),
                        format!("{label} の権限を確認できません: {err}"),
                    ),
                }
            }
            match is_writable_by_owner(path) {
                Ok(true) => push(
                    items,
                    DoctorLevel::Ok,
                    "writable",
                    Some(path),
                    format!("{label} は書き込み可能です"),
                ),
                Ok(false) => push(
                    items,
                    DoctorLevel::Error,
                    "not_writable",
                    Some(path),
                    format!("{label} に書き込み権限がありません"),
                ),
                Err(err) => push(
                    items,
                    DoctorLevel::Error,
                    "perm_unknown",
                    Some(path),
                    format!("{label} の書き込み可否を確認できません: {err}"),
                ),
            }
        }
    }
}

/// ワークスペースを読み取り専用で診断する。
pub fn diagnose_workspace(workspace: &Path) -> DoctorReport {
    let mut items = Vec::new();

    // workspace
    match fs::symlink_metadata(workspace) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            push(
                &mut items,
                DoctorLevel::Error,
                "missing",
                Some(workspace),
                "ワークスペースが存在しません",
            );
            return DoctorReport { items };
        }
        Err(err) => {
            push(
                &mut items,
                DoctorLevel::Error,
                "stat_error",
                Some(workspace),
                format!("ワークスペースを確認できません: {err}"),
            );
            return DoctorReport { items };
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                push(
                    &mut items,
                    DoctorLevel::Error,
                    "symlink",
                    Some(workspace),
                    "ワークスペースが symlink です（拒否）",
                );
                return DoctorReport { items };
            }
            if !meta.is_dir() {
                push(
                    &mut items,
                    DoctorLevel::Error,
                    "not_dir",
                    Some(workspace),
                    "ワークスペースがディレクトリではありません",
                );
                return DoctorReport { items };
            }
            push(
                &mut items,
                DoctorLevel::Ok,
                "exists",
                Some(workspace),
                "ワークスペースは存在します",
            );
            match is_writable_by_owner(workspace) {
                Ok(true) => push(
                    &mut items,
                    DoctorLevel::Ok,
                    "writable",
                    Some(workspace),
                    "ワークスペースは書き込み可能です",
                ),
                Ok(false) => push(
                    &mut items,
                    DoctorLevel::Error,
                    "not_writable",
                    Some(workspace),
                    "ワークスペースに書き込み権限がありません",
                ),
                Err(err) => push(
                    &mut items,
                    DoctorLevel::Error,
                    "perm_unknown",
                    Some(workspace),
                    format!("ワークスペース権限を確認できません: {err}"),
                ),
            }
        }
    }

    // .hako-guard config dir/file
    let state_dir = workspace.join(".hako-guard");
    check_dir(&mut items, &state_dir, ".hako-guard ディレクトリ", true);
    let config_path = state_dir.join("config.toml");
    check_file(&mut items, &config_path, "config.toml", true, false);
    // config parse
    if config_path.exists() && !is_symlink(&config_path).unwrap_or(true) {
        match config::GuardConfig::load(&config_path) {
            Ok(_) => push(
                &mut items,
                DoctorLevel::Ok,
                "config_parse",
                Some(&config_path),
                "config.toml は読み込み可能です",
            ),
            Err(err) => push(
                &mut items,
                DoctorLevel::Error,
                "config_broken",
                Some(&config_path),
                format!("config.toml が破損/不正です: {err}"),
            ),
        }
    }

    // audit
    let audit_dir = workspace.join(".hako-audit");
    check_dir(&mut items, &audit_dir, "監査ログディレクトリ", true);
    let audit_path = audit_dir.join("audit.jsonl");
    check_file(&mut items, &audit_path, "監査ログ", true, true);
    if audit_path.exists() && !is_symlink(&audit_path).unwrap_or(true) {
        let log = AuditLog::default_for_workspace(workspace);
        match log.verify() {
            Ok(report) if report.ok => push(
                &mut items,
                DoctorLevel::Ok,
                "audit_verify",
                Some(&audit_path),
                "監査ログの整合性は正常です",
            ),
            Ok(report) => push(
                &mut items,
                DoctorLevel::Error,
                "audit_broken",
                Some(&audit_path),
                format!("監査ログの整合性エラー: {} 件", report.issues.len()),
            ),
            Err(err) => push(
                &mut items,
                DoctorLevel::Error,
                "audit_error",
                Some(&audit_path),
                format!("監査ログを検証できません: {err}"),
            ),
        }
    }

    // budget
    let budget_path = workspace.join(".hako-budget.state");
    check_file(&mut items, &budget_path, "予算状態ファイル", true, true);
    if budget_path.exists() && !is_symlink(&budget_path).unwrap_or(true) {
        match fs::read_to_string(&budget_path) {
            Ok(content) => {
                if budget_state_looks_valid(&content) {
                    push(
                        &mut items,
                        DoctorLevel::Ok,
                        "budget_parse",
                        Some(&budget_path),
                        "予算状態ファイルは読み込み可能です",
                    );
                } else {
                    push(
                        &mut items,
                        DoctorLevel::Error,
                        "budget_broken",
                        Some(&budget_path),
                        "予算状態ファイルが破損しています（fail-closed）",
                    );
                }
            }
            Err(err) => push(
                &mut items,
                DoctorLevel::Error,
                "budget_read",
                Some(&budget_path),
                format!("予算状態ファイルを読めません: {err}"),
            ),
        }
    }

    // snapshots dir
    let snap_dir = workspace.join(".hako-snapshots");
    check_dir(&mut items, &snap_dir, "スナップショットディレクトリ", true);

    // watchdog
    let watchdog_path = workspace.join(".hako-watchdog.state");
    check_file(
        &mut items,
        &watchdog_path,
        "ウォッチドッグ状態ファイル",
        true,
        true,
    );
    if watchdog_path.exists() && !is_symlink(&watchdog_path).unwrap_or(true) {
        match fs::read_to_string(&watchdog_path) {
            Ok(content) => {
                let looks_ok = content
                    .lines()
                    .any(|l| l.trim().starts_with("last_heartbeat_unix_secs="))
                    && content
                        .lines()
                        .any(|l| l.trim().starts_with("timeout_secs="));
                if looks_ok {
                    push(
                        &mut items,
                        DoctorLevel::Ok,
                        "watchdog_parse",
                        Some(&watchdog_path),
                        "ウォッチドッグ状態ファイルは読み込み可能です",
                    );
                } else {
                    push(
                        &mut items,
                        DoctorLevel::Error,
                        "watchdog_broken",
                        Some(&watchdog_path),
                        "ウォッチドッグ状態ファイルが破損しています",
                    );
                }
            }
            Err(err) => push(
                &mut items,
                DoctorLevel::Error,
                "watchdog_read",
                Some(&watchdog_path),
                format!("ウォッチドッグ状態ファイルを読めません: {err}"),
            ),
        }
    }

    DoctorReport { items }
}

fn budget_state_looks_valid(content: &str) -> bool {
    let mut date = false;
    let mut runs = false;
    let mut yen = false;
    let mut lim_runs = false;
    let mut lim_yen = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return false;
        };
        match k.trim() {
            "date" => {
                if v.trim().len() != 10 {
                    return false;
                }
                date = true;
            }
            "runs_used" => {
                if v.trim().parse::<u64>().is_err() {
                    return false;
                }
                runs = true;
            }
            "yen_used" => {
                if v.trim().parse::<u64>().is_err() {
                    return false;
                }
                yen = true;
            }
            "daily_run_limit" => {
                if v.trim().parse::<u64>().is_err() {
                    return false;
                }
                lim_runs = true;
            }
            "daily_yen_limit" => {
                if v.trim().parse::<u64>().is_err() {
                    return false;
                }
                lim_yen = true;
            }
            "last_seen_unix" => {
                if v.trim().parse::<u64>().is_err() {
                    return false;
                }
            }
            "window_events" => { /* allow; validated by loader */ }
            _ => return false,
        }
    }
    date && runs && yen && lim_runs && lim_yen
}
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// テキスト形式で診断レポートを描画する。
pub fn render_text_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str("hako-guard doctor\n");
    for item in &report.items {
        let tag = match item.level {
            DoctorLevel::Ok => "OK",
            DoctorLevel::Warn => "WARN",
            DoctorLevel::Error => "ERROR",
        };
        out.push_str(&format!("- [{}] {}: {}", tag, item.code, item.message));
        if let Some(p) = &item.path {
            out.push_str(&format!(" ({})", p));
        }
        out.push('\n');
    }
    let errors = report
        .items
        .iter()
        .filter(|i| i.level == DoctorLevel::Error)
        .count();
    let warns = report
        .items
        .iter()
        .filter(|i| i.level == DoctorLevel::Warn)
        .count();
    out.push_str(&format!("summary: errors={errors} warnings={warns}\n"));
    out
}

/// JSON 形式で診断レポートを描画する。
pub fn render_json_report(report: &DoctorReport) -> String {
    let errors = report
        .items
        .iter()
        .filter(|i| i.level == DoctorLevel::Error)
        .count();
    let warns = report
        .items
        .iter()
        .filter(|i| i.level == DoctorLevel::Warn)
        .count();
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"ok\": {},\n",
        if report.has_error() { "false" } else { "true" }
    ));
    out.push_str(&format!("  \"errors\": {errors},\n"));
    out.push_str(&format!("  \"warnings\": {warns},\n"));
    out.push_str("  \"items\": [\n");
    for (i, item) in report.items.iter().enumerate() {
        out.push_str("    {");
        out.push_str(&format!(
            "\"level\":\"{}\",",
            json_escape(item.level.as_str())
        ));
        out.push_str(&format!("\"code\":\"{}\",", json_escape(&item.code)));
        match &item.path {
            Some(p) => out.push_str(&format!("\"path\":\"{}\",", json_escape(p))),
            None => out.push_str("\"path\":null,"),
        }
        out.push_str(&format!("\"message\":\"{}\"", json_escape(&item.message)));
        out.push('}');
        if i + 1 < report.items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Layout {
        base: PathBuf,
    }
    impl Layout {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir()
                .join(format!("hako-doctor-{name}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).unwrap();
            Self { base }
        }
        fn ws(&self) -> PathBuf {
            let ws = self.base.join("ws");
            fs::create_dir_all(&ws).unwrap();
            ws
        }
    }
    impl Drop for Layout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn empty_workspace_reports_missing_state_but_not_error() {
        let l = Layout::new("empty");
        let ws = l.ws();
        let report = diagnose_workspace(&ws);
        // missing config/state is warn/missing, but workspace itself is ok
        assert!(report
            .items
            .iter()
            .any(|i| i.code == "exists" && i.level == DoctorLevel::Ok));
        // no broken/corruption errors on empty fresh dir
        assert!(!report.items.iter().any(|i| i.level == DoctorLevel::Error
            && (i.code == "config_broken"
                || i.code == "audit_broken"
                || i.code == "budget_broken")));
    }

    #[test]
    fn healthy_workspace_is_ok() {
        let l = Layout::new("healthy");
        let ws = l.ws();
        // init minimal valid state
        let cfg_dir = ws.join(".hako-guard");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("config.toml"), "workspace_path = \".\"\ndaily_run_limit = 20\ndaily_yen_limit = 500\nwatchdog_timeout_secs = 60\nestop_file = \".hako-estop\"\nsnapshot_dir = \".hako-snapshots\"\nsnapshot_keep_generations = 20\naudit_log_file = \".hako-audit/audit.jsonl\"\nbudget_file = \".hako-budget.state\"\n").unwrap();
        fs::create_dir_all(ws.join(".hako-audit")).unwrap();
        fs::create_dir_all(ws.join(".hako-snapshots")).unwrap();
        // valid budget
        fs::write(
            ws.join(".hako-budget.state"),
            "date=2030-01-01\nruns_used=0\nyen_used=0\ndaily_run_limit=20\ndaily_yen_limit=500\n",
        )
        .unwrap();
        // valid watchdog
        fs::write(
            ws.join(".hako-watchdog.state"),
            "last_heartbeat_unix_secs=100\ntimeout_secs=120\nauto_paused=false\n",
        )
        .unwrap();
        // valid audit line
        let log = AuditLog::default_for_workspace(&ws);
        log.record("run", "allow", "ok", "test", "detail").unwrap();

        let report = diagnose_workspace(&ws);
        assert!(
            !report.has_error(),
            "unexpected errors: {:?}",
            report
                .items
                .iter()
                .filter(|i| i.level == DoctorLevel::Error)
                .collect::<Vec<_>>()
        );
        assert_eq!(report.exit_code(), 0);
        let text = render_text_report(&report);
        assert!(text.contains("summary: errors=0"));
        let json = render_json_report(&report);
        assert!(json.contains("\"ok\": true"));
    }

    #[test]
    fn detects_broken_config_and_budget_and_watchdog() {
        let l = Layout::new("broken");
        let ws = l.ws();
        let cfg_dir = ws.join(".hako-guard");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("config.toml"), "this is = [broken").unwrap();
        fs::create_dir_all(ws.join(".hako-audit")).unwrap();
        fs::write(ws.join(".hako-audit/audit.jsonl"), "not-json\n").unwrap();
        fs::write(ws.join(".hako-budget.state"), "garbage").unwrap();
        fs::write(ws.join(".hako-watchdog.state"), "broken").unwrap();
        fs::create_dir_all(ws.join(".hako-snapshots")).unwrap();

        let report = diagnose_workspace(&ws);
        assert!(report.has_error());
        assert!(report.items.iter().any(|i| i.code == "config_broken"));
        assert!(report
            .items
            .iter()
            .any(|i| i.code == "audit_error" || i.code == "audit_broken"));
        assert!(report.items.iter().any(|i| i.code == "budget_broken"));
        assert!(report.items.iter().any(|i| i.code == "watchdog_broken"));
        assert_eq!(report.exit_code(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn detects_symlink_escape_and_overly_permissive_modes() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let l = Layout::new("symlink");
        let ws = l.ws();
        let cfg_dir = ws.join(".hako-guard");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("config.toml"), "workspace_path = \".\"\ndaily_run_limit = 20\ndaily_yen_limit = 500\nwatchdog_timeout_secs = 60\nestop_file = \".hako-estop\"\nsnapshot_dir = \".hako-snapshots\"\nsnapshot_keep_generations = 20\naudit_log_file = \".hako-audit/audit.jsonl\"\nbudget_file = \".hako-budget.state\"\n").unwrap();
        fs::create_dir_all(ws.join(".hako-audit")).unwrap();
        fs::create_dir_all(ws.join(".hako-snapshots")).unwrap();

        // overly permissive config
        let mut perms = fs::metadata(cfg_dir.join("config.toml"))
            .unwrap()
            .permissions();
        perms.set_mode(0o644);
        fs::set_permissions(cfg_dir.join("config.toml"), perms).unwrap();

        let report = diagnose_workspace(&ws);
        assert!(report.items.iter().any(|i| i.code == "perm_too_open"
            && i.path.as_deref().unwrap_or("").ends_with("config.toml")));

        // symlinked audit dir
        let l2 = Layout::new("symlink2");
        let ws2 = l2.ws();
        let outside = l2.base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, ws2.join(".hako-audit")).unwrap();
        let cfg_dir2 = ws2.join(".hako-guard");
        fs::create_dir_all(&cfg_dir2).unwrap();
        fs::write(cfg_dir2.join("config.toml"), "schema_version = 1\n[limits]\nmax_changed_lines = 400\n[network]\nallow_domains = []\n").unwrap();
        let report2 = diagnose_workspace(&ws2);
        assert!(report2.has_error());
        assert!(report2.items.iter().any(
            |i| i.code == "symlink" && i.path.as_deref().unwrap_or("").contains(".hako-audit")
        ));
    }

    #[test]
    fn missing_workspace_is_error() {
        let l = Layout::new("missingws");
        let ws = l.base.join("nope");
        let report = diagnose_workspace(&ws);
        assert!(report.has_error());
        assert!(report.items.iter().any(|i| i.code == "missing"));
        let json = render_json_report(&report);
        assert!(json.contains("\"ok\": false"));
    }
}
