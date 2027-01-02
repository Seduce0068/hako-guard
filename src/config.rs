use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::guard::detect_secret;

pub const CONFIG_DIR_NAME: &str = ".hako-guard";
pub const CONFIG_FILE_NAME: &str = "config.toml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardConfig {
    pub workspace_path: String,
    pub daily_run_limit: u32,
    pub daily_yen_limit: u32,
    pub watchdog_timeout_secs: u64,
    pub estop_file: String,
    pub snapshot_dir: String,
    pub snapshot_keep_generations: u32,
    pub audit_log_file: String,
    pub budget_file: String,
    /// コマンド許可リストプロファイル（strict/standard/permissive）。
    pub command_allowlist_profile: String,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            workspace_path: ".".to_string(),
            daily_run_limit: 20,
            daily_yen_limit: 500,
            watchdog_timeout_secs: 60,
            estop_file: ".hako-estop".to_string(),
            snapshot_dir: ".hako-snapshots".to_string(),
            snapshot_keep_generations: 20,
            audit_log_file: ".hako-audit/audit.jsonl".to_string(),
            budget_file: ".hako-budget.state".to_string(),
            command_allowlist_profile: crate::guard::CommandAllowlistProfile::default_profile()
                .as_str()
                .to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    Parse(String),
    Validation(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(msg) => write!(f, "入出力エラー: {}", msg),
            ConfigError::Parse(msg) => write!(f, "設定の読み取りエラー: {}", msg),
            ConfigError::Validation(msg) => write!(f, "設定の確認エラー: {}", msg),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<io::Error> for ConfigError {
    fn from(value: io::Error) -> Self {
        ConfigError::Io(value.to_string())
    }
}

pub fn config_dir(base_dir: &Path) -> PathBuf {
    base_dir.join(CONFIG_DIR_NAME)
}

pub fn config_path(base_dir: &Path) -> PathBuf {
    config_dir(base_dir).join(CONFIG_FILE_NAME)
}

impl GuardConfig {
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        let mut cfg = Self::default();
        let mut seen_workspace_path = false;
        let mut seen_daily_run_limit = false;
        let mut seen_daily_yen_limit = false;
        let mut seen_watchdog_timeout_secs = false;
        let mut seen_estop_file = false;
        let mut seen_snapshot_dir = false;
        let mut seen_snapshot_keep_generations = false;
        let mut seen_audit_log_file = false;
        let mut seen_budget_file = false;
        let mut seen_command_allowlist_profile = false;

        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| {
                ConfigError::Parse(format!(
                    "{}行目: key = value の形式ではありません",
                    line_no + 1
                ))
            })?;
            let key = key.trim();
            let value = parse_value(value.trim(), line_no + 1)?;
            match key {
                "workspace_path" => {
                    cfg.workspace_path = value;
                    seen_workspace_path = true;
                }
                "daily_run_limit" => {
                    cfg.daily_run_limit = parse_u32(key, &value, line_no + 1)?;
                    seen_daily_run_limit = true;
                }
                "daily_yen_limit" => {
                    cfg.daily_yen_limit = parse_u32(key, &value, line_no + 1)?;
                    seen_daily_yen_limit = true;
                }
                "watchdog_timeout_secs" => {
                    cfg.watchdog_timeout_secs = parse_u64(key, &value, line_no + 1)?;
                    seen_watchdog_timeout_secs = true;
                }
                "estop_file" => {
                    cfg.estop_file = value;
                    seen_estop_file = true;
                }
                "snapshot_dir" => {
                    cfg.snapshot_dir = value;
                    seen_snapshot_dir = true;
                }
                "snapshot_keep_generations" => {
                    cfg.snapshot_keep_generations = parse_u32(key, &value, line_no + 1)?;
                    seen_snapshot_keep_generations = true;
                }
                "audit_log_file" => {
                    cfg.audit_log_file = value;
                    seen_audit_log_file = true;
                }
                "budget_file" => {
                    cfg.budget_file = value;
                    seen_budget_file = true;
                }
                "command_allowlist_profile" => {
                    cfg.command_allowlist_profile = value;
                    seen_command_allowlist_profile = true;
                }
                _ => {
                    return Err(ConfigError::Parse(format!(
                        "{}行目: 未対応の設定項目です: {}",
                        line_no + 1,
                        key
                    )));
                }
            }
        }

        // Allow partial configs? No - better require known keys only but defaults are used for missing.
        // Missing keys keep defaults; this is friendly for forward/manual edits.
        let _ = (
            seen_workspace_path,
            seen_daily_run_limit,
            seen_daily_yen_limit,
            seen_watchdog_timeout_secs,
            seen_estop_file,
            seen_snapshot_dir,
            seen_snapshot_keep_generations,
            seen_audit_log_file,
            seen_budget_file,
            seen_command_allowlist_profile,
        );

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        Self::parse(&content)
    }

    pub fn to_file_string(&self) -> String {
        let mut out = String::new();
        out.push_str("# hako-guard config (simple key = value)\n");
        out.push_str(&format!(
            "workspace_path = {}\n",
            quote_value(&self.workspace_path)
        ));
        out.push_str(&format!("daily_run_limit = {}\n", self.daily_run_limit));
        out.push_str(&format!("daily_yen_limit = {}\n", self.daily_yen_limit));
        out.push_str(&format!(
            "watchdog_timeout_secs = {}\n",
            self.watchdog_timeout_secs
        ));
        out.push_str(&format!("estop_file = {}\n", quote_value(&self.estop_file)));
        out.push_str(&format!(
            "snapshot_dir = {}\n",
            quote_value(&self.snapshot_dir)
        ));
        out.push_str(&format!(
            "snapshot_keep_generations = {}\n",
            self.snapshot_keep_generations
        ));
        out.push_str(&format!(
            "audit_log_file = {}\n",
            quote_value(&self.audit_log_file)
        ));
        out.push_str(&format!(
            "budget_file = {}\n",
            quote_value(&self.budget_file)
        ));
        out.push_str(&format!(
            "command_allowlist_profile = {}\n",
            quote_value(&self.command_allowlist_profile)
        ));
        out
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let content = self.to_file_string();
        let temp = temp_path_for(path)?;
        let write_result = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            set_private_permissions(&temp)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp);
            return Err(ConfigError::Io(err.to_string()));
        }
        if let Err(err) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(ConfigError::Io(err.to_string()));
        }
        // rename 後にも権限を確実に設定する（既存ファイル置換時の環境差を吸収）。
        set_private_permissions(path).map_err(|err| ConfigError::Io(err.to_string()))?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_path_field("workspace_path", &self.workspace_path)?;
        validate_path_field("estop_file", &self.estop_file)?;
        validate_path_field("snapshot_dir", &self.snapshot_dir)?;
        validate_path_field("audit_log_file", &self.audit_log_file)?;
        validate_path_field("budget_file", &self.budget_file)?;

        if self.daily_run_limit == 0 {
            return Err(ConfigError::Validation(
                "daily_run_limit は 1 以上で指定してください。".to_string(),
            ));
        }
        if self.daily_yen_limit == 0 {
            return Err(ConfigError::Validation(
                "daily_yen_limit は 1 以上で指定してください。".to_string(),
            ));
        }
        if self.watchdog_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "watchdog_timeout_secs は 1 以上で指定してください。".to_string(),
            ));
        }
        if self.snapshot_keep_generations == 0 {
            return Err(ConfigError::Validation(
                "snapshot_keep_generations は 1 以上で指定してください。".to_string(),
            ));
        }

        for (name, value) in [
            ("workspace_path", self.workspace_path.as_str()),
            ("estop_file", self.estop_file.as_str()),
            ("snapshot_dir", self.snapshot_dir.as_str()),
            ("audit_log_file", self.audit_log_file.as_str()),
            ("budget_file", self.budget_file.as_str()),
            (
                "command_allowlist_profile",
                self.command_allowlist_profile.as_str(),
            ),
        ] {
            if let Some(kind) = detect_secret(value) {
                return Err(ConfigError::Validation(format!(
                    "{} に秘密情報（{}）が含まれている可能性があります。",
                    name, kind
                )));
            }
        }

        // fail-closed: unknown profile is rejected.
        if crate::guard::CommandAllowlistProfile::parse_name(&self.command_allowlist_profile)
            .is_none()
        {
            return Err(ConfigError::Validation(format!(
                "command_allowlist_profile が不正です（strict/standard/permissive を指定してください）: {}",
                self.command_allowlist_profile
            )));
        }
        Ok(())
    }

    pub fn resolve_path(&self, base_dir: &Path, raw: &str) -> PathBuf {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        }
    }

    pub fn workspace_dir(&self, base_dir: &Path) -> PathBuf {
        self.resolve_path(base_dir, &self.workspace_path)
    }
}

fn parse_value(raw: &str, line_no: usize) -> Result<String, ConfigError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(ConfigError::Parse(format!("{}行目: 値が空です", line_no)));
    }
    if let Some(stripped) = value.strip_prefix('"') {
        let Some(end) = stripped.rfind('"') else {
            return Err(ConfigError::Parse(format!(
                "{}行目: 文字列の引用符が閉じていません",
                line_no
            )));
        };
        let inner = &stripped[..end];
        if end != stripped.len() - 1 {
            return Err(ConfigError::Parse(format!(
                "{}行目: 引用符の後に余分な文字があります",
                line_no
            )));
        }
        return Ok(inner.to_string());
    }
    Ok(value.to_string())
}

fn quote_value(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn parse_u32(key: &str, value: &str, line_no: usize) -> Result<u32, ConfigError> {
    value.parse::<u32>().map_err(|_| {
        ConfigError::Parse(format!(
            "{}行目: {} は整数（u32）で指定してください",
            line_no, key
        ))
    })
}

fn parse_u64(key: &str, value: &str, line_no: usize) -> Result<u64, ConfigError> {
    value.parse::<u64>().map_err(|_| {
        ConfigError::Parse(format!(
            "{}行目: {} は整数（u64）で指定してください",
            line_no, key
        ))
    })
}

fn validate_path_field(name: &str, value: &str) -> Result<(), ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{} は空にできません。",
            name
        )));
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err(ConfigError::Validation(format!(
            "{} に制御文字は使えません。",
            name
        )));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Err(ConfigError::Validation(format!(
            "{} に URL は指定できません（ローカルパスを指定してください）。",
            name
        )));
    }
    Ok(())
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

fn set_private_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorLevel {
    Ok,
    Warn,
    Error,
}

impl DoctorLevel {
    pub fn label(self) -> &'static str {
        match self {
            DoctorLevel::Ok => "OK",
            DoctorLevel::Warn => "WARN",
            DoctorLevel::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorItem {
    pub level: DoctorLevel,
    pub name: String,
    pub message: String,
    pub remedy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub items: Vec<DoctorItem>,
}

impl DoctorReport {
    pub fn has_error(&self) -> bool {
        self.items
            .iter()
            .any(|item| item.level == DoctorLevel::Error)
    }

    pub fn has_warn(&self) -> bool {
        self.items
            .iter()
            .any(|item| item.level == DoctorLevel::Warn)
    }

    pub fn ok_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.level == DoctorLevel::Ok)
            .count()
    }

    pub fn warn_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.level == DoctorLevel::Warn)
            .count()
    }

    pub fn error_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.level == DoctorLevel::Error)
            .count()
    }
}

pub fn init_layout(base_dir: &Path, force: bool) -> Result<Vec<PathBuf>, ConfigError> {
    let cfg_dir = config_dir(base_dir);
    let cfg_path = config_path(base_dir);
    let cfg = GuardConfig::default();
    let workspace = cfg.workspace_dir(base_dir);
    let snapshot_dir = cfg.resolve_path(base_dir, &cfg.snapshot_dir);
    let audit_dir = cfg
        .resolve_path(base_dir, &cfg.audit_log_file)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| base_dir.join(".hako-audit"));

    if cfg_path.exists() && !force {
        return Err(ConfigError::Validation(format!(
            "設定ファイルが既に存在します: {} (--force で上書きできます)",
            cfg_path.display()
        )));
    }

    fs::create_dir_all(&cfg_dir)?;
    fs::create_dir_all(&workspace)?;
    fs::create_dir_all(&snapshot_dir)?;
    fs::create_dir_all(&audit_dir)?;
    set_private_dir_permissions(&cfg_dir)?;

    cfg.save_atomic(&cfg_path)?;

    // 空の .gitignore 的な案内ではなく、E-STOP 説明ファイルを置かない（誤停止防止）。
    // ただしディレクトリは一式用意する。
    let keep = cfg_dir.join(".keep");
    if !keep.exists() {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&keep)?;
        f.write_all(b"# hako-guard managed directory\n")?;
        f.sync_all()?;
        set_private_permissions(&keep)?;
    }

    Ok(vec![cfg_dir, workspace, snapshot_dir, audit_dir, cfg_path])
}

fn set_private_dir_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn doctor(base_dir: &Path) -> DoctorReport {
    let mut items = Vec::new();
    let cfg_path = config_path(base_dir);

    let cfg = match GuardConfig::load(&cfg_path) {
        Ok(cfg) => {
            items.push(DoctorItem {
                level: DoctorLevel::Ok,
                name: "設定ファイル".to_string(),
                message: format!("設定を読み込みました: {}", cfg_path.display()),
                remedy: "対応は不要です。".to_string(),
            });
            cfg
        }
        Err(err) => {
            items.push(DoctorItem {
                level: DoctorLevel::Error,
                name: "設定ファイル".to_string(),
                message: format!("設定を読み込めません: {}", err),
                remedy: "hako-guard init --dir <path> を実行して設定を作り直してください。"
                    .to_string(),
            });
            // 以降はデフォルトで診断を続ける（できる範囲で情報を出す）。
            GuardConfig::default()
        }
    };

    // config値の秘密情報チェック（load成功時も再確認）
    let mut secret_found = false;
    for (name, value) in [
        ("workspace_path", cfg.workspace_path.as_str()),
        ("estop_file", cfg.estop_file.as_str()),
        ("snapshot_dir", cfg.snapshot_dir.as_str()),
        ("audit_log_file", cfg.audit_log_file.as_str()),
        ("budget_file", cfg.budget_file.as_str()),
    ] {
        if let Some(kind) = detect_secret(value) {
            secret_found = true;
            items.push(DoctorItem {
                level: DoctorLevel::Error,
                name: "秘密情報チェック".to_string(),
                message: format!("{} に秘密情報（{}）らしき値があります。", name, kind),
                remedy:
                    "設定値から秘密情報を削除し、必要なら環境変数や安全な保管先を使ってください。"
                        .to_string(),
            });
        }
    }
    if !secret_found {
        items.push(DoctorItem {
            level: DoctorLevel::Ok,
            name: "秘密情報チェック".to_string(),
            message: "設定値に秘密情報らしき文字列は見つかりませんでした。".to_string(),
            remedy: "対応は不要です。".to_string(),
        });
    }

    let cfg_dir = config_dir(base_dir);
    check_dir(&mut items, "設定ディレクトリ", &cfg_dir, true);

    let workspace = cfg.workspace_dir(base_dir);
    check_dir(&mut items, "ワークスペース", &workspace, false);

    let snapshot_dir = cfg.resolve_path(base_dir, &cfg.snapshot_dir);
    check_dir(&mut items, "スナップショット領域", &snapshot_dir, false);
    check_writable(&mut items, "スナップショット書き込み", &snapshot_dir);

    let audit_path = cfg.resolve_path(base_dir, &cfg.audit_log_file);
    if let Some(parent) = audit_path.parent() {
        check_dir(&mut items, "監査ログディレクトリ", parent, false);
        check_writable(&mut items, "監査ログ書き込み", parent);
    }

    // E-STOP 状態
    let estop_path = cfg.resolve_path(&workspace, &cfg.estop_file);
    if estop_path.exists() {
        items.push(DoctorItem {
            level: DoctorLevel::Warn,
            name: "E-STOP".to_string(),
            message: format!("E-STOP が有効です（マーカーあり: {}）。", estop_path.display()),
            remedy: "意図した停止ならそのままで問題ありません。再開する場合はマーカーを確認して削除してください。".to_string(),
        });
    } else {
        items.push(DoctorItem {
            level: DoctorLevel::Ok,
            name: "E-STOP".to_string(),
            message: "E-STOP は有効ではありません。".to_string(),
            remedy: "対応は不要です。".to_string(),
        });
    }

    // config file permissions (unix)
    check_file_permissions(&mut items, &cfg_path);

    // validation summary for key numeric ranges (already validated on parse, but show explicit values)
    if cfg.snapshot_keep_generations == 0
        || cfg.watchdog_timeout_secs == 0
        || cfg.daily_run_limit == 0
        || cfg.daily_yen_limit == 0
    {
        items.push(DoctorItem {
            level: DoctorLevel::Error,
            name: "設定値の範囲".to_string(),
            message: "0 を指定できない項目に 0 が設定されています。".to_string(),
            remedy: "daily_run_limit / daily_yen_limit / watchdog_timeout_secs / snapshot_keep_generations を 1 以上にしてください。".to_string(),
        });
    } else {
        items.push(DoctorItem {
            level: DoctorLevel::Ok,
            name: "設定値の範囲".to_string(),
            message: format!(
                "上限値は妥当です（回数 {}/日, 予算 {} 円/日, タイムアウト {} 秒, スナップショット保持 {} 世代）。",
                cfg.daily_run_limit, cfg.daily_yen_limit, cfg.watchdog_timeout_secs, cfg.snapshot_keep_generations
            ),
            remedy: "対応は不要です。".to_string(),
        });
    }

    DoctorReport { items }
}

fn check_dir(items: &mut Vec<DoctorItem>, name: &str, path: &Path, expect_private: bool) {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                items.push(DoctorItem {
                    level: DoctorLevel::Error,
                    name: name.to_string(),
                    message: format!("{} がシンボリックリンクです: {}", name, path.display()),
                    remedy: "リンクを削除し、実ディレクトリを作成してください。".to_string(),
                });
                return;
            }
            if !meta.is_dir() {
                items.push(DoctorItem {
                    level: DoctorLevel::Error,
                    name: name.to_string(),
                    message: format!("{} がディレクトリではありません: {}", name, path.display()),
                    remedy: "該当パスを退避してから、ディレクトリを作成してください。".to_string(),
                });
                return;
            }
            #[cfg(unix)]
            if expect_private {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    items.push(DoctorItem {
                        level: DoctorLevel::Warn,
                        name: name.to_string(),
                        message: format!(
                            "{} の権限が緩めです: {:o} ({})",
                            name,
                            mode,
                            path.display()
                        ),
                        remedy: "chmod 700 で所有者のみに制限してください。".to_string(),
                    });
                    return;
                }
            }
            #[cfg(not(unix))]
            {
                let _ = expect_private;
            }
            items.push(DoctorItem {
                level: DoctorLevel::Ok,
                name: name.to_string(),
                message: format!("{} を確認しました: {}", name, path.display()),
                remedy: "対応は不要です。".to_string(),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            items.push(DoctorItem {
                level: DoctorLevel::Warn,
                name: name.to_string(),
                message: format!("{} が見つかりません: {}", name, path.display()),
                remedy: "hako-guard init --dir <path> を実行して初期化してください。".to_string(),
            });
        }
        Err(err) => {
            items.push(DoctorItem {
                level: DoctorLevel::Error,
                name: name.to_string(),
                message: format!(
                    "{} を確認できませんでした: {} ({})",
                    name,
                    path.display(),
                    err
                ),
                remedy: "パスと権限を確認してください。".to_string(),
            });
        }
    }
}

fn check_writable(items: &mut Vec<DoctorItem>, name: &str, dir: &Path) {
    if !dir.exists() {
        items.push(DoctorItem {
            level: DoctorLevel::Warn,
            name: name.to_string(),
            message: format!(
                "書き込み確認をスキップしました（ディレクトリなし）: {}",
                dir.display()
            ),
            remedy: "先に init でディレクトリを作成してください。".to_string(),
        });
        return;
    }
    let probe = dir.join(".hako-doctor-write-probe");
    let result = (|| -> io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)?;
        f.write_all(b"ok\n")?;
        f.sync_all()?;
        fs::remove_file(&probe)?;
        Ok(())
    })();
    match result {
        Ok(()) => items.push(DoctorItem {
            level: DoctorLevel::Ok,
            name: name.to_string(),
            message: format!("書き込み可能です: {}", dir.display()),
            remedy: "対応は不要です。".to_string(),
        }),
        Err(err) => items.push(DoctorItem {
            level: DoctorLevel::Error,
            name: name.to_string(),
            message: format!("書き込みできません: {} ({})", dir.display(), err),
            remedy: "ディレクトリの権限・空き容量を確認してください。".to_string(),
        }),
    }
}

fn check_file_permissions(items: &mut Vec<DoctorItem>, path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                items.push(DoctorItem {
                    level: DoctorLevel::Error,
                    name: "設定ファイル権限".to_string(),
                    message: format!("設定ファイルがシンボリックリンクです: {}", path.display()),
                    remedy: "リンクを削除し、実ファイルとして再作成してください。".to_string(),
                });
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    items.push(DoctorItem {
                        level: DoctorLevel::Warn,
                        name: "設定ファイル権限".to_string(),
                        message: format!(
                            "設定ファイルの権限が緩めです: {:o} ({})",
                            mode,
                            path.display()
                        ),
                        remedy: "chmod 600 で所有者のみ読み書きに制限してください。".to_string(),
                    });
                } else {
                    items.push(DoctorItem {
                        level: DoctorLevel::Ok,
                        name: "設定ファイル権限".to_string(),
                        message: format!("設定ファイル権限は適切です: {:o}", mode),
                        remedy: "対応は不要です。".to_string(),
                    });
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                items.push(DoctorItem {
                    level: DoctorLevel::Ok,
                    name: "設定ファイル権限".to_string(),
                    message: "この環境ではUnix権限チェックを省略しました。".to_string(),
                    remedy: "対応は不要です。".to_string(),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // already reported in config load check
        }
        Err(err) => {
            items.push(DoctorItem {
                level: DoctorLevel::Warn,
                name: "設定ファイル権限".to_string(),
                message: format!("権限を確認できませんでした: {} ({})", path.display(), err),
                remedy: "パスと権限を確認してください。".to_string(),
            });
        }
    }
}

pub fn render_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str("hako-guard doctor\n");
    out.push_str(&format!(
        "結果: OK={} WARN={} ERROR={}\n",
        report.ok_count(),
        report.warn_count(),
        report.error_count()
    ));
    for item in &report.items {
        out.push_str(&format!(
            "[{}] {}\n  状態: {}\n  対処: {}\n",
            item.level.label(),
            item.name,
            item.message,
            item.remedy
        ));
    }
    if report.has_error() {
        out.push_str("判定: 重大な問題があります。上の対処を行ってください。\n");
    } else if report.has_warn() {
        out.push_str("判定: 注意点がありますが、致命的な問題は見つかりませんでした。\n");
    } else {
        out.push_str("判定: 問題は見つかりませんでした。\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hako-guard-config-{label}-{}-{}",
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

    #[test]
    fn default_round_trip_parse_and_save() {
        let temp = TempDir::new("roundtrip");
        let path = temp.path().join("config.toml");
        let cfg = GuardConfig::default();
        cfg.save_atomic(&path).expect("save");
        let loaded = GuardConfig::load(&path).expect("load");
        assert_eq!(loaded, cfg);
        let text = fs::read_to_string(&path).expect("read");
        assert!(text.contains("daily_run_limit = 20"));
        assert!(text.contains("workspace_path = \".\""));
        assert!(text.contains("command_allowlist_profile = \"standard\""));
        assert_eq!(loaded.command_allowlist_profile, "standard");
    }

    #[test]
    fn parse_rejects_invalid_values() {
        let err = GuardConfig::parse("daily_run_limit = 0\n").unwrap_err();
        assert!(err.to_string().contains("daily_run_limit"));

        let err = GuardConfig::parse("watchdog_timeout_secs = nope\n").unwrap_err();
        assert!(err.to_string().contains("watchdog_timeout_secs"));

        let err = GuardConfig::parse("unknown_key = 1\n").unwrap_err();
        assert!(err.to_string().contains("未対応"));

        let err = GuardConfig::parse("estop_file = \"unterminated\n").unwrap_err();
        assert!(err.to_string().contains("引用符"));
    }

    #[test]
    fn parse_rejects_unknown_command_allowlist_profile_fail_closed() {
        let err = GuardConfig::parse("command_allowlist_profile = \"dev\"\n").unwrap_err();
        assert!(err.to_string().contains("command_allowlist_profile"));
        assert!(err.to_string().contains("strict/standard/permissive"));

        let err = GuardConfig::parse("command_allowlist_profile = \"\"\n").unwrap_err();
        assert!(err.to_string().contains("command_allowlist_profile"));

        let ok = GuardConfig::parse("command_allowlist_profile = \"strict\"\n").expect("strict");
        assert_eq!(ok.command_allowlist_profile, "strict");
        let ok =
            GuardConfig::parse("command_allowlist_profile = \"permissive\"\n").expect("permissive");
        assert_eq!(ok.command_allowlist_profile, "permissive");
    }

    #[test]
    fn parse_rejects_secret_like_value() {
        let secret = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz123456");
        let input = format!("workspace_path = \"{}\"\n", secret);
        let err = GuardConfig::parse(&input).unwrap_err();
        assert!(err.to_string().contains("秘密情報"));
    }

    #[test]
    fn init_creates_layout_and_protects_existing() {
        let temp = TempDir::new("init");
        let created = init_layout(temp.path(), false).expect("init");
        assert!(created.iter().any(|p| p.ends_with("config.toml")));
        assert!(config_path(temp.path()).exists());
        assert!(config_dir(temp.path()).exists());
        assert!(temp.path().join(".hako-snapshots").exists());
        assert!(temp.path().join(".hako-audit").exists());

        let err = init_layout(temp.path(), false).unwrap_err();
        assert!(err.to_string().contains("既に存在"));

        // force overwrite
        let _ = init_layout(temp.path(), true).expect("force init");
        let loaded = GuardConfig::load(&config_path(temp.path())).expect("load");
        assert_eq!(loaded, GuardConfig::default());
    }

    #[test]
    fn doctor_reports_ok_for_initialized_layout() {
        let temp = TempDir::new("doctor-ok");
        init_layout(temp.path(), false).expect("init");
        let report = doctor(temp.path());
        assert!(
            !report.has_error(),
            "report should not have errors: {:?}",
            report.items
        );
        assert!(report.ok_count() > 0);
        let rendered = render_doctor_report(&report);
        assert!(rendered.contains("判定:"));
        assert!(rendered.contains("OK"));
    }

    #[test]
    fn doctor_reports_error_when_config_missing_or_broken() {
        let temp = TempDir::new("doctor-bad");
        // no init -> missing config / dirs
        let report = doctor(temp.path());
        assert!(report.has_error());
        let rendered = render_doctor_report(&report);
        assert!(rendered.contains("ERROR"));
        assert!(rendered.contains("重大な問題"));

        // broken config
        let temp2 = TempDir::new("doctor-broken");
        let dir = config_dir(temp2.path());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CONFIG_FILE_NAME), "daily_run_limit = 0\n").unwrap();
        let report2 = doctor(temp2.path());
        assert!(report2.has_error());
    }

    #[cfg(unix)]
    #[test]
    fn save_atomic_sets_private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new("perm");
        let path = temp.path().join("config.toml");
        GuardConfig::default().save_atomic(&path).expect("save");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
