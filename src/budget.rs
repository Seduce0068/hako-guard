//! 日次の実行回数・変更行数予算の永続化と判定。
//!
//! 日次上限に加えて、ローリング時間窓（例: 1時間/24時間）でのコマンド数・
//! 消費量集計と閾値チェックを行う。破損状態ファイルや時刻逆行は
//! フェイルクローズで拒否する。

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowEvent {
    unix_secs: u64,
    yen: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// ローリング時間窓の上限設定。
pub struct BudgetWindow {
    /// 窓の長さ（秒）。
    pub window_secs: u64,
    /// 窓内の最大実行回数。
    pub max_runs: u32,
    /// 窓内の最大消費量（円）。
    pub max_yen: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// ローリング窓の設定セット（空なら日次のみ）。
pub struct BudgetWindowLimits {
    pub windows: Vec<BudgetWindow>,
}

impl BudgetWindowLimits {
    /// 既定値（1時間/24時間）。
    pub fn defaults() -> Self {
        Self {
            windows: vec![
                BudgetWindow {
                    window_secs: 60 * 60,
                    max_runs: 20,
                    max_yen: 500,
                },
                BudgetWindow {
                    window_secs: 24 * 60 * 60,
                    max_runs: 200,
                    max_yen: 5_000,
                },
            ],
        }
    }

    /// 窓なし。
    pub fn none() -> Self {
        Self {
            windows: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `BudgetGuard` 構造体。
pub struct BudgetGuard {
    daily_run_limit: u32,
    runs_used: u32,
    daily_yen_limit: u32,
    yen_used: u32,
    date_key: String,
    last_seen_unix: Option<u64>,
    window_events: Vec<WindowEvent>,
    corrupted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `BudgetStatus` 列挙型。
pub enum BudgetStatus {
    Allowed {
        remaining_runs: u32,
        remaining_yen: u32,
    },
    Exhausted {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetAlertLevel {
    Ok,
    Warn,
    Critical,
    Exceeded,
}

impl BudgetAlertLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetAlertLevel::Ok => "ok",
            BudgetAlertLevel::Warn => "warn",
            BudgetAlertLevel::Critical => "critical",
            BudgetAlertLevel::Exceeded => "exceeded",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetThresholds {
    pub warn_pct: u32,
    pub critical_pct: u32,
}

impl Default for BudgetThresholds {
    fn default() -> Self {
        Self {
            warn_pct: 80,
            critical_pct: 95,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetSummary {
    pub date_key: String,
    pub runs_used: u32,
    pub daily_run_limit: u32,
    pub runs_remaining: u32,
    pub yen_used: u32,
    pub daily_yen_limit: u32,
    pub yen_remaining: u32,
    pub run_usage_pct: u32,
    pub yen_usage_pct: u32,
    pub usage_pct: u32,
    pub level: BudgetAlertLevel,
    pub warn_pct: u32,
    pub critical_pct: u32,
    pub estimated_runs_remaining: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PersistedBudget {
    date_key: String,
    runs_used: u32,
    yen_used: u32,
    daily_run_limit: u32,
    daily_yen_limit: u32,
    last_seen_unix: Option<u64>,
    window_events: Vec<WindowEvent>,
}

impl BudgetGuard {
    /// `new` を処理する。
    pub fn new(daily_run_limit: u32, daily_yen_limit: u32) -> Self {
        Self::with_date(today_date_key(), daily_run_limit, daily_yen_limit)
    }

    /// `with_date` を処理する。
    pub fn with_date(
        date_key: impl Into<String>,
        daily_run_limit: u32,
        daily_yen_limit: u32,
    ) -> Self {
        Self {
            daily_run_limit,
            runs_used: 0,
            daily_yen_limit,
            yen_used: 0,
            date_key: date_key.into(),
            last_seen_unix: None,
            window_events: Vec::new(),
            corrupted: false,
        }
    }

    fn corrupted_for_date(today_key: &str, daily_run_limit: u32, daily_yen_limit: u32) -> Self {
        let mut guard = Self::with_date(today_key, daily_run_limit, daily_yen_limit);
        guard.corrupted = true;
        guard
    }

    /// 保存ファイルがあれば読み込み、無い・破損・不正時は安全な初期値で新規作成する。
    pub fn load_or_new(path: &Path, daily_run_limit: u32, daily_yen_limit: u32) -> Self {
        Self::load_or_new_for_date(path, daily_run_limit, daily_yen_limit, &today_date_key())
    }

    /// `load_or_new_for_date` を処理する。
    ///
    /// 破損状態ファイルはフェイルクローズ（判定時に拒否）として扱う。
    pub fn load_or_new_for_date(
        path: &Path,
        daily_run_limit: u32,
        daily_yen_limit: u32,
        today_key: &str,
    ) -> Self {
        let fallback = Self::with_date(today_key, daily_run_limit, daily_yen_limit);
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return fallback,
            Err(_) => return Self::corrupted_for_date(today_key, daily_run_limit, daily_yen_limit),
        };
        let Some(persisted) = parse_budget_file(&content) else {
            return Self::corrupted_for_date(today_key, daily_run_limit, daily_yen_limit);
        };
        let mut guard = Self {
            daily_run_limit: persisted.daily_run_limit,
            runs_used: persisted.runs_used,
            daily_yen_limit: persisted.daily_yen_limit,
            yen_used: persisted.yen_used,
            date_key: persisted.date_key,
            last_seen_unix: persisted.last_seen_unix,
            window_events: persisted.window_events,
            corrupted: false,
        };
        guard.maybe_reset_for_date(today_key);
        guard
    }

    /// 破損した状態ファイルを読み込んだ場合に true。
    pub fn is_corrupted(&self) -> bool {
        self.corrupted
    }

    /// 日付が変わっていたら利用回数・利用円額をリセットする。
    pub fn maybe_reset_for_date(&mut self, today_key: &str) -> bool {
        if self.date_key == today_key {
            return false;
        }
        self.date_key = today_key.to_string();
        self.runs_used = 0;
        self.yen_used = 0;
        true
    }

    /// 一時ファイルへ書いてから原子的に置き換える。
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut content = format!(
            "date={}\nruns_used={}\nyen_used={}\ndaily_run_limit={}\ndaily_yen_limit={}\n",
            self.date_key,
            self.runs_used,
            self.yen_used,
            self.daily_run_limit,
            self.daily_yen_limit
        );
        if let Some(ts) = self.last_seen_unix {
            content.push_str(&format!("last_seen_unix={}\n", ts));
        }
        if !self.window_events.is_empty() {
            content.push_str("window_events=");
            for (i, ev) in self.window_events.iter().enumerate() {
                if i > 0 {
                    content.push(',');
                }
                content.push_str(&format!("{}:{}", ev.unix_secs, ev.yen));
            }
            content.push('\n');
        }
        let temp = temp_path_for(path)?;
        let write_result = (|| -> io::Result<()> {
            let mut file = fs::File::create(&temp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(err);
        }
        Ok(())
    }

    /// `check` を処理する。
    pub fn check(&self, estimated_yen: u32) -> BudgetStatus {
        if self.corrupted {
            return BudgetStatus::Exhausted {
                reason: "予算状態ファイルが破損しているためフェイルクローズで停止しました。"
                    .to_string(),
            };
        }
        if self.runs_used >= self.daily_run_limit {
            return BudgetStatus::Exhausted {
                reason: "本日の利用回数上限に達したため停止しました。".to_string(),
            };
        }
        if self.yen_used.saturating_add(estimated_yen) > self.daily_yen_limit {
            return BudgetStatus::Exhausted {
                reason: "本日の上限予算を超えるため実行を止めました。".to_string(),
            };
        }
        BudgetStatus::Allowed {
            remaining_runs: self.daily_run_limit - self.runs_used,
            remaining_yen: self.daily_yen_limit - self.yen_used,
        }
    }

    /// 時刻注入つき判定。日次上限・ローリング窓・時刻逆行・破損状態を検査する。
    pub fn check_with_time(
        &self,
        estimated_yen: u32,
        now_unix: u64,
        windows: &BudgetWindowLimits,
    ) -> BudgetStatus {
        if self.corrupted {
            return BudgetStatus::Exhausted {
                reason: "予算状態ファイルが破損しているためフェイルクローズで停止しました。"
                    .to_string(),
            };
        }
        if let Some(last) = self.last_seen_unix {
            if now_unix < last {
                return BudgetStatus::Exhausted {
                    reason: "時刻逆行を検知したためフェイルクローズで停止しました。".to_string(),
                };
            }
        }
        let daily = self.check(estimated_yen);
        if matches!(daily, BudgetStatus::Exhausted { .. }) {
            return daily;
        }
        for window in &windows.windows {
            let (runs, yen) = self.window_usage(now_unix, window.window_secs);
            if runs >= window.max_runs {
                return BudgetStatus::Exhausted {
                    reason: format!(
                        "直近{}秒の実行回数上限({})に達したため停止しました。",
                        window.window_secs, window.max_runs
                    ),
                };
            }
            if yen.saturating_add(estimated_yen) > window.max_yen {
                return BudgetStatus::Exhausted {
                    reason: format!(
                        "直近{}秒の予算上限({}円)を超えるため停止しました。",
                        window.window_secs, window.max_yen
                    ),
                };
            }
        }
        daily
    }

    fn window_usage(&self, now_unix: u64, window_secs: u64) -> (u32, u32) {
        let start = now_unix.saturating_sub(window_secs.saturating_sub(1));
        let mut runs: u32 = 0;
        let mut yen: u32 = 0;
        for ev in &self.window_events {
            if ev.unix_secs >= start && ev.unix_secs <= now_unix {
                runs = runs.saturating_add(1);
                yen = yen.saturating_add(ev.yen);
            }
        }
        (runs, yen)
    }

    /// 古いイベントを破棄して状態を正規化する。
    pub fn prune_to_now(&mut self, now_unix: u64, windows: &BudgetWindowLimits) {
        let max_window = windows
            .windows
            .iter()
            .map(|w| w.window_secs)
            .max()
            .unwrap_or(0);
        if max_window == 0 {
            if self.window_events.len() > 1024 {
                let keep_from = self.window_events.len() - 1024;
                self.window_events.drain(0..keep_from);
            }
            return;
        }
        let start = now_unix.saturating_sub(max_window.saturating_sub(1));
        self.window_events
            .retain(|ev| ev.unix_secs >= start && ev.unix_secs <= now_unix);
    }

    /// 正常完了時のみ消費を記録する（エラー時は呼ばない＝回数保護）。
    pub fn record_success(&mut self, spent_yen: u32) {
        self.runs_used = self.runs_used.saturating_add(1);
        self.yen_used = self.yen_used.saturating_add(spent_yen);
    }

    /// 時刻注入つき記録。窓イベントも追加し、時刻を前進させる。
    pub fn record_success_at(&mut self, spent_yen: u32, now_unix: u64) -> Result<(), String> {
        if self.corrupted {
            return Err("予算状態ファイルが破損しています".to_string());
        }
        if let Some(last) = self.last_seen_unix {
            if now_unix < last {
                return Err("時刻逆行を検知しました".to_string());
            }
        }
        self.runs_used = self.runs_used.saturating_add(1);
        self.yen_used = self.yen_used.saturating_add(spent_yen);
        self.window_events.push(WindowEvent {
            unix_secs: now_unix,
            yen: spent_yen,
        });
        self.last_seen_unix = Some(now_unix);
        Ok(())
    }

    /// 現在のUNIX時刻（秒）を返す。テストでは `*_at` 系を使う。
    pub fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// `remaining_runs` を処理する。
    pub fn remaining_runs(&self) -> u32 {
        self.daily_run_limit.saturating_sub(self.runs_used)
    }

    /// `remaining_yen` を処理する。
    pub fn remaining_yen(&self) -> u32 {
        self.daily_yen_limit.saturating_sub(self.yen_used)
    }

    /// `date_key` を処理する。
    pub fn date_key(&self) -> &str {
        &self.date_key
    }

    /// `runs_used` を処理する。
    pub fn runs_used(&self) -> u32 {
        self.runs_used
    }

    /// `yen_used` を処理する。
    pub fn yen_used(&self) -> u32 {
        self.yen_used
    }

    /// `daily_run_limit` を処理する。
    pub fn daily_run_limit(&self) -> u32 {
        self.daily_run_limit
    }

    /// `daily_yen_limit` を処理する。
    pub fn daily_yen_limit(&self) -> u32 {
        self.daily_yen_limit
    }

    pub fn usage_pct(used: u32, limit: u32) -> u32 {
        if limit == 0 {
            return if used == 0 { 0 } else { 100 };
        }
        let pct = (used as u64).saturating_mul(100) / (limit as u64);
        if pct > 100 {
            100
        } else {
            pct as u32
        }
    }

    pub fn alert_level(&self) -> BudgetAlertLevel {
        self.alert_level_with_thresholds(BudgetThresholds::default())
    }

    pub fn alert_level_with_thresholds(&self, thresholds: BudgetThresholds) -> BudgetAlertLevel {
        let warn = thresholds.warn_pct.min(100);
        let critical = thresholds.critical_pct.max(warn).min(100);
        let run_pct = Self::usage_pct(self.runs_used, self.daily_run_limit);
        let yen_pct = Self::usage_pct(self.yen_used, self.daily_yen_limit);
        let pct = run_pct.max(yen_pct);
        let exceeded =
            self.runs_used >= self.daily_run_limit || self.yen_used >= self.daily_yen_limit;
        if exceeded || pct >= 100 {
            BudgetAlertLevel::Exceeded
        } else if pct >= critical {
            BudgetAlertLevel::Critical
        } else if pct >= warn {
            BudgetAlertLevel::Warn
        } else {
            BudgetAlertLevel::Ok
        }
    }

    pub fn summary(&self) -> BudgetSummary {
        self.summary_with_thresholds(BudgetThresholds::default())
    }

    pub fn summary_with_thresholds(&self, thresholds: BudgetThresholds) -> BudgetSummary {
        let warn = thresholds.warn_pct.min(100);
        let critical = thresholds.critical_pct.max(warn).min(100);
        let runs_remaining = self.remaining_runs();
        let yen_remaining = self.remaining_yen();
        let run_usage_pct = Self::usage_pct(self.runs_used, self.daily_run_limit);
        let yen_usage_pct = Self::usage_pct(self.yen_used, self.daily_yen_limit);
        let usage_pct = run_usage_pct.max(yen_usage_pct);
        let avg_yen = self.yen_used.checked_div(self.runs_used).unwrap_or(0);
        let est_by_yen = if let Some(v) = yen_remaining.checked_div(avg_yen) {
            v
        } else if self.daily_yen_limit == 0 {
            0
        } else {
            u32::MAX
        };
        let estimated_runs_remaining = if runs_remaining < est_by_yen {
            runs_remaining
        } else {
            est_by_yen
        };
        let level = self.alert_level_with_thresholds(BudgetThresholds {
            warn_pct: warn,
            critical_pct: critical,
        });
        BudgetSummary {
            date_key: self.date_key.clone(),
            runs_used: self.runs_used,
            daily_run_limit: self.daily_run_limit,
            runs_remaining,
            yen_used: self.yen_used,
            daily_yen_limit: self.daily_yen_limit,
            yen_remaining,
            run_usage_pct,
            yen_usage_pct,
            usage_pct,
            level,
            warn_pct: warn,
            critical_pct: critical,
            estimated_runs_remaining,
        }
    }
}

/// `today_date_key` を処理する。
pub fn today_date_key() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    date_key_from_unix_secs(secs)
}

/// `date_key_from_unix_secs` を処理する。
pub fn date_key_from_unix_secs(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}", year, month, day)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

fn parse_budget_file(content: &str) -> Option<PersistedBudget> {
    let mut date_key = None;
    let mut runs_used = None;
    let mut yen_used = None;
    let mut daily_run_limit = None;
    let mut daily_yen_limit = None;
    let mut last_seen_unix: Option<u64> = None;
    let mut window_events: Vec<WindowEvent> = Vec::new();
    let mut saw_window_events = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim();
        let value = value.trim();
        match key {
            "date" => date_key = Some(value.to_string()),
            "runs_used" => runs_used = Some(value.parse::<u32>().ok()?),
            "yen_used" => yen_used = Some(value.parse::<u32>().ok()?),
            "daily_run_limit" => daily_run_limit = Some(value.parse::<u32>().ok()?),
            "daily_yen_limit" => daily_yen_limit = Some(value.parse::<u32>().ok()?),
            "last_seen_unix" => {
                last_seen_unix = Some(value.parse::<u64>().ok()?);
            }
            "window_events" => {
                if saw_window_events {
                    return None;
                }
                saw_window_events = true;
                window_events = parse_window_events(value)?;
            }
            _ => return None,
        }
    }
    let date_key = date_key?;
    if !is_valid_date_key(&date_key) {
        return None;
    }
    let runs_used = runs_used?;
    let yen_used = yen_used?;
    let daily_run_limit = daily_run_limit?;
    let daily_yen_limit = daily_yen_limit?;
    // fail-closed: イベント件数がruns_usedと矛盾する明白な破損は拒否
    if saw_window_events && (window_events.len() as u32) > runs_used.saturating_add(100_000) {
        return None;
    }
    // fail-closed: last_seen_unix が無いのに window_events がある/逆も不整合として拒否
    if saw_window_events && last_seen_unix.is_none() && !window_events.is_empty() {
        return None;
    }
    if last_seen_unix.is_some() && !saw_window_events {
        // 許容: 旧形式からの移行中はイベント無しを許す
    }
    // イベント時刻が逆行していたら破損
    let mut prev: Option<u64> = None;
    for ev in &window_events {
        if let Some(p) = prev {
            if ev.unix_secs < p {
                return None;
            }
        }
        prev = Some(ev.unix_secs);
    }
    if let Some(last) = last_seen_unix {
        if let Some(max_ev) = window_events.iter().map(|e| e.unix_secs).max() {
            if max_ev > last {
                return None;
            }
        }
    }
    Some(PersistedBudget {
        date_key,
        runs_used,
        yen_used,
        daily_run_limit,
        daily_yen_limit,
        last_seen_unix,
        window_events,
    })
}

fn parse_window_events(value: &str) -> Option<Vec<WindowEvent>> {
    if value.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for item in value.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return None;
        }
        let (ts_s, yen_s) = item.split_once(':')?;
        let unix_secs = ts_s.trim().parse::<u64>().ok()?;
        let yen = yen_s.trim().parse::<u32>().ok()?;
        out.push(WindowEvent { unix_secs, yen });
    }
    Some(out)
}

/// `is_valid_date_key` を処理する。
pub fn is_valid_date_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }
    let month = value[5..7].parse::<u32>().unwrap_or(0);
    let day = value[8..10].parse::<u32>().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn temp_path_for(path: &Path) -> io::Result<PathBuf> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "保存先のファイル名がありません",
        )
    })?;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut temp_name = OsString::from(".");
    temp_name.push(file_name);
    temp_name.push(format!(".tmp-{}-{}-{}", std::process::id(), nanos, seq));
    Ok(path.with_file_name(temp_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct TempBudgetLayout {
        base: PathBuf,
    }

    impl TempBudgetLayout {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "hako-guard-budget-test-{}-{}",
                std::process::id(),
                id
            ));
            fs::create_dir_all(&base).expect("create temp base");
            Self { base }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.base.join(name)
        }
    }

    impl Drop for TempBudgetLayout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn enforces_run_and_cost_limits_fail_closed() {
        let mut budget = BudgetGuard::new(2, 100);
        assert!(matches!(budget.check(40), BudgetStatus::Allowed { .. }));
        budget.record_success(40);
        assert_eq!(budget.remaining_runs(), 1);
        assert_eq!(budget.remaining_yen(), 60);

        assert!(matches!(budget.check(70), BudgetStatus::Exhausted { .. }));
        budget.record_success(50);
        assert!(matches!(budget.check(1), BudgetStatus::Exhausted { .. }));
    }

    #[test]
    fn date_key_conversion_is_calendar_correct() {
        assert_eq!(date_key_from_unix_secs(0), "1970-01-01");
        assert_eq!(date_key_from_unix_secs(946_684_800), "2000-01-01");
        assert_eq!(date_key_from_unix_secs(1_798_761_600), "2027-01-01");
        assert!(is_valid_date_key(&today_date_key()));
        assert!(!is_valid_date_key("2027-13-01"));
        assert!(!is_valid_date_key("2027-1-1"));
        assert!(!is_valid_date_key("not-a-date"));
    }

    #[test]
    fn save_and_load_roundtrip_persists_usage_and_limits() {
        let layout = TempBudgetLayout::new();
        let path = layout.path("budget.state");
        let mut budget = BudgetGuard::with_date("2030-01-02", 2, 100);
        budget.record_success(40);

        budget.save(&path).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("date=2030-01-02"));
        assert!(content.contains("runs_used=1"));
        assert!(content.contains("yen_used=40"));
        assert!(content.contains("daily_run_limit=2"));
        assert!(content.contains("daily_yen_limit=100"));

        let loaded = BudgetGuard::load_or_new_for_date(&path, 99, 999, "2030-01-02");
        assert_eq!(loaded.date_key(), "2030-01-02");
        assert_eq!(loaded.runs_used(), 1);
        assert_eq!(loaded.yen_used(), 40);
        assert_eq!(loaded.daily_run_limit(), 2);
        assert_eq!(loaded.daily_yen_limit(), 100);
        assert_eq!(loaded.remaining_runs(), 1);
        assert_eq!(loaded.remaining_yen(), 60);
    }

    #[test]
    fn load_resets_usage_when_date_changes() {
        let layout = TempBudgetLayout::new();
        let path = layout.path("budget.state");
        let mut budget = BudgetGuard::with_date("2030-01-02", 2, 100);
        budget.record_success(40);
        budget.save(&path).unwrap();

        let loaded = BudgetGuard::load_or_new_for_date(&path, 2, 100, "2030-01-03");
        assert_eq!(loaded.date_key(), "2030-01-03");
        assert_eq!(loaded.runs_used(), 0);
        assert_eq!(loaded.yen_used(), 0);
        assert_eq!(loaded.remaining_runs(), 2);
        assert_eq!(loaded.remaining_yen(), 100);

        let mut same_day = BudgetGuard::with_date("2030-01-02", 2, 100);
        same_day.record_success(10);
        assert!(!same_day.maybe_reset_for_date("2030-01-02"));
        assert_eq!(same_day.runs_used(), 1);
        assert!(same_day.maybe_reset_for_date("2030-01-03"));
        assert_eq!(same_day.runs_used(), 0);
    }

    #[test]
    fn load_falls_back_to_safe_default_when_file_is_missing_or_corrupt() {
        let layout = TempBudgetLayout::new();
        let missing = layout.path("missing.state");
        let fresh = BudgetGuard::load_or_new_for_date(&missing, 3, 300, "2030-01-01");
        assert_eq!(fresh.date_key(), "2030-01-01");
        assert_eq!(fresh.runs_used(), 0);
        assert_eq!(fresh.daily_run_limit(), 3);
        assert_eq!(fresh.daily_yen_limit(), 300);

        let corrupt_cases = [
            "garbage without separators",
            "date=2030-01-01\nruns_used=abc\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\n",
            "date=2030-99-99\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nunknown=1\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nfree money\n",
        ];
        for (index, case) in corrupt_cases.iter().enumerate() {
            let path = layout.path(&format!("corrupt-{}.state", index));
            fs::write(&path, case).unwrap();
            let loaded = BudgetGuard::load_or_new_for_date(&path, 3, 300, "2030-01-01");
            assert_eq!(loaded.date_key(), "2030-01-01", "case={index}");
            assert_eq!(loaded.runs_used(), 0, "case={index}");
            assert_eq!(loaded.daily_run_limit(), 3, "case={index}");
            assert_eq!(loaded.daily_yen_limit(), 300, "case={index}");
        }
    }

    #[test]
    fn save_creates_parent_dirs_and_leaves_no_temp_files() {
        let layout = TempBudgetLayout::new();
        let path = layout.path("nested/dir/budget.state");
        let mut budget = BudgetGuard::with_date("2030-01-02", 5, 500);
        budget.record_success(25);
        budget.save(&path).unwrap();
        budget.record_success(75);
        budget.save(&path).unwrap();

        let loaded = BudgetGuard::load_or_new_for_date(&path, 5, 500, "2030-01-02");
        assert_eq!(loaded.runs_used(), 2);
        assert_eq!(loaded.yen_used(), 100);

        let dir = path.parent().unwrap();
        let entries: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["budget.state".to_string()]);
    }

    #[test]
    fn load_or_new_uses_today_and_saved_limits() {
        let layout = TempBudgetLayout::new();
        let path = layout.path("budget.state");
        let mut budget = BudgetGuard::new(2, 100);
        budget.record_success(10);
        budget.save(&path).unwrap();

        let loaded = BudgetGuard::load_or_new(&path, 50, 5_000);
        assert_eq!(loaded.date_key(), today_date_key());
        assert_eq!(loaded.runs_used(), 1);
        assert_eq!(loaded.yen_used(), 10);
        assert_eq!(loaded.daily_run_limit(), 2);
        assert_eq!(loaded.daily_yen_limit(), 100);
    }

    #[test]
    fn alert_levels_cover_boundaries_and_zero_limits() {
        // 0%
        let b = BudgetGuard::with_date("2030-01-01", 10, 1000);
        let s = b.summary();
        assert_eq!(s.run_usage_pct, 0);
        assert_eq!(s.yen_usage_pct, 0);
        assert_eq!(s.usage_pct, 0);
        assert_eq!(s.level, BudgetAlertLevel::Ok);
        assert_eq!(s.estimated_runs_remaining, 10);

        // 79% (just under 80%)
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 1000);
        for _ in 0..79 {
            b.record_success(0);
        }
        assert_eq!(b.summary().usage_pct, 79);
        assert_eq!(b.summary().level, BudgetAlertLevel::Ok);

        // 80% boundary
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 1000);
        for _ in 0..80 {
            b.record_success(0);
        }
        assert_eq!(b.summary().usage_pct, 80);
        assert_eq!(b.summary().level, BudgetAlertLevel::Warn);

        // 95% boundary
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 1000);
        for _ in 0..95 {
            b.record_success(0);
        }
        assert_eq!(b.summary().usage_pct, 95);
        assert_eq!(b.summary().level, BudgetAlertLevel::Critical);

        // 100% / exceeded
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 1000);
        for _ in 0..100 {
            b.record_success(0);
        }
        let s = b.summary();
        assert_eq!(s.usage_pct, 100);
        assert_eq!(s.level, BudgetAlertLevel::Exceeded);
        assert_eq!(s.runs_remaining, 0);

        // limit 0 => hard cap (0 >= 0 means exhausted; pct is 0/0 -> 0 by safe rule)
        let b = BudgetGuard::with_date("2030-01-01", 0, 0);
        let s = b.summary();
        assert_eq!(s.level, BudgetAlertLevel::Exceeded);
        assert_eq!(s.run_usage_pct, 0);
        assert_eq!(s.estimated_runs_remaining, 0);

        // overflow-safe: huge limits, small usage
        let mut b = BudgetGuard::with_date("2030-01-01", u32::MAX, u32::MAX);
        b.record_success(u32::MAX / 2);
        let s = b.summary();
        assert!(s.yen_usage_pct <= 100);
        assert_eq!(s.level, BudgetAlertLevel::Ok);
    }

    #[test]
    fn custom_thresholds_and_summary_persisted_load() {
        let mut b = BudgetGuard::with_date("2030-01-01", 10, 100);
        for _ in 0..5 {
            b.record_success(10);
        } // 50%
        let t = BudgetThresholds {
            warn_pct: 40,
            critical_pct: 60,
        };
        let s = b.summary_with_thresholds(t);
        assert_eq!(s.level, BudgetAlertLevel::Warn);
        assert_eq!(s.warn_pct, 40);
        assert_eq!(s.critical_pct, 60);

        let t2 = BudgetThresholds {
            warn_pct: 40,
            critical_pct: 50,
        };
        let s2 = b.summary_with_thresholds(t2);
        assert_eq!(s2.level, BudgetAlertLevel::Critical);

        // persistence + load
        let layout = TempBudgetLayout::new();
        let path = layout.path("budget.state");
        let mut budget = BudgetGuard::with_date("2030-01-02", 10, 100);
        for _ in 0..8 {
            budget.record_success(10);
        }
        budget.save(&path).unwrap();
        let loaded = BudgetGuard::load_or_new_for_date(&path, 10, 100, "2030-01-02");
        let s = loaded.summary();
        assert_eq!(s.runs_used, 8);
        assert_eq!(s.yen_used, 80);
        assert_eq!(s.usage_pct, 80);
        assert_eq!(s.level, BudgetAlertLevel::Warn);
        assert_eq!(s.runs_remaining, 2);
        assert_eq!(s.yen_remaining, 20);
    }

    #[test]
    fn boundary_zero_and_large_values_do_not_panic() {
        let b = BudgetGuard::new(0, 0);
        let s = b.check(0);
        assert!(matches!(s, BudgetStatus::Exhausted { .. }));

        let mut big = BudgetGuard::new(u32::MAX, u32::MAX);
        for _ in 0..3 {
            let status = big.check(10);
            assert!(matches!(status, BudgetStatus::Allowed { .. }));
            big.record_success(10);
        }
        // still within large limits; should not panic
        let status = big.check(0);
        assert!(matches!(status, BudgetStatus::Allowed { .. }));
        assert_eq!(big.runs_used(), 3);
    }

    #[test]
    fn rolling_window_boundary_and_expiry_is_deterministic() {
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 10_000);
        let windows = BudgetWindowLimits {
            windows: vec![BudgetWindow {
                window_secs: 10,
                max_runs: 2,
                max_yen: 1_000,
            }],
        };
        assert!(matches!(
            b.check_with_time(10, 100, &windows),
            BudgetStatus::Allowed { .. }
        ));
        b.record_success_at(10, 100).unwrap();
        assert!(matches!(
            b.check_with_time(10, 101, &windows),
            BudgetStatus::Allowed { .. }
        ));
        b.record_success_at(10, 101).unwrap();

        let denied = b.check_with_time(1, 109, &windows);
        match denied {
            BudgetStatus::Exhausted { reason } => assert!(reason.contains("10秒")),
            _ => panic!("expected exhausted at boundary"),
        }

        assert!(matches!(
            b.check_with_time(1, 110, &windows),
            BudgetStatus::Allowed { .. }
        ));
        b.record_success_at(1, 110).unwrap();
        assert!(matches!(
            b.check_with_time(1, 110, &windows),
            BudgetStatus::Exhausted { .. }
        ));
        assert!(matches!(
            b.check_with_time(1, 111, &windows),
            BudgetStatus::Allowed { .. }
        ));
    }

    #[test]
    fn rolling_window_denies_when_run_or_yen_limit_exceeded() {
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 10_000);
        let windows = BudgetWindowLimits {
            windows: vec![
                BudgetWindow {
                    window_secs: 60 * 60,
                    max_runs: 2,
                    max_yen: 100,
                },
                BudgetWindow {
                    window_secs: 24 * 60 * 60,
                    max_runs: 10,
                    max_yen: 100,
                },
            ],
        };
        b.record_success_at(60, 1_000).unwrap();
        b.record_success_at(30, 1_100).unwrap();
        let denied = b.check_with_time(1, 1_200, &windows);
        assert!(matches!(denied, BudgetStatus::Exhausted { .. }));

        let mut b2 = BudgetGuard::with_date("2030-01-01", 100, 10_000);
        let yen_windows = BudgetWindowLimits {
            windows: vec![BudgetWindow {
                window_secs: 24 * 60 * 60,
                max_runs: 10,
                max_yen: 100,
            }],
        };
        b2.record_success_at(80, 10_000).unwrap();
        let denied = b2.check_with_time(30, 10_100, &yen_windows);
        match denied {
            BudgetStatus::Exhausted { reason } => assert!(reason.contains("予算上限")),
            _ => panic!("expected yen exhausted"),
        }
        assert!(matches!(
            b2.check_with_time(20, 10_100, &yen_windows),
            BudgetStatus::Allowed { .. }
        ));
    }

    #[test]
    fn clock_rewind_fails_closed() {
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 10_000);
        let windows = BudgetWindowLimits::defaults();
        b.record_success_at(10, 1_000).unwrap();
        let denied = b.check_with_time(1, 999, &windows);
        match denied {
            BudgetStatus::Exhausted { reason } => assert!(reason.contains("時刻逆行")),
            _ => panic!("expected clock rewind denial"),
        }
        let err = b.record_success_at(1, 999).unwrap_err();
        assert!(err.contains("時刻逆行"));
        assert!(matches!(
            b.check_with_time(1, 1_000, &windows),
            BudgetStatus::Allowed { .. }
        ));
    }

    #[test]
    fn corrupted_state_file_fails_closed() {
        let layout = TempBudgetLayout::new();
        let windows = BudgetWindowLimits::defaults();
        let cases = [
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nwindow_events=not-a-ts\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nlast_seen_unix=abc\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nlast_seen_unix=100\nwindow_events=200:10\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nlast_seen_unix=100\nwindow_events=100:10,90:1\n",
            "date=2030-01-01\nruns_used=1\nyen_used=0\ndaily_run_limit=3\ndaily_yen_limit=300\nwindow_events=100:10\n",
        ];
        for (i, case) in cases.iter().enumerate() {
            let fpath = layout.path(&format!("corrupt-win-{i}.state"));
            fs::write(&fpath, case).unwrap();
            let loaded = BudgetGuard::load_or_new_for_date(&fpath, 3, 300, "2030-01-01");
            assert!(loaded.is_corrupted(), "case={i}");
            let denied = loaded.check_with_time(1, 200, &windows);
            match denied {
                BudgetStatus::Exhausted { reason } => {
                    assert!(reason.contains("フェイルクローズ"), "case={i}: {reason}")
                }
                _ => panic!("case={i} should fail closed"),
            }
        }

        let bad_path = layout.path("dir-as-state");
        fs::create_dir_all(&bad_path).unwrap();
        let loaded = BudgetGuard::load_or_new_for_date(&bad_path, 3, 300, "2030-01-01");
        assert!(loaded.is_corrupted());
        assert!(matches!(
            loaded.check_with_time(0, 1, &windows),
            BudgetStatus::Exhausted { .. }
        ));
    }

    #[test]
    fn rolling_window_state_roundtrip_and_prune() {
        let layout = TempBudgetLayout::new();
        let fpath = layout.path("budget.state");
        let windows = BudgetWindowLimits {
            windows: vec![BudgetWindow {
                window_secs: 100,
                max_runs: 10,
                max_yen: 1000,
            }],
        };
        let mut b = BudgetGuard::with_date("2030-01-01", 100, 10_000);
        b.record_success_at(10, 100).unwrap();
        b.record_success_at(20, 150).unwrap();
        b.prune_to_now(150, &windows);
        b.save(&fpath).unwrap();

        let loaded = BudgetGuard::load_or_new_for_date(&fpath, 100, 10_000, "2030-01-01");
        assert!(!loaded.is_corrupted());
        let denied = loaded.check_with_time(
            0,
            150,
            &BudgetWindowLimits {
                windows: vec![BudgetWindow {
                    window_secs: 100,
                    max_runs: 2,
                    max_yen: 1000,
                }],
            },
        );
        assert!(matches!(denied, BudgetStatus::Exhausted { .. }));
        assert!(matches!(
            loaded.check_with_time(
                0,
                251,
                &BudgetWindowLimits {
                    windows: vec![BudgetWindow {
                        window_secs: 100,
                        max_runs: 2,
                        max_yen: 1000
                    }],
                }
            ),
            BudgetStatus::Allowed { .. }
        ));
    }
}
