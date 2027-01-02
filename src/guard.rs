//! Fail-Closed のポリシー評価と作業フォルダ境界チェック。

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// 安全プリセット（許可する操作の範囲）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyPreset {
    /// 読む・整理するだけ（書き込み・削除・外部通信をすべて遮断）。
    ReadOnly,
    /// 隔離フォルダ内での作成・編集のみ許可（推奨）。
    WorkspaceOnly,
    /// 隔離フォルダ内＋明示的な確認付きで外部送信を許可。
    ExternalWithConfirm,
}

/// ガードが評価する操作種別。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionKind {
    /// ファイル読み取り。
    ReadFile { path: PathBuf },
    /// ファイル書き込み。
    WriteFile {
        path: PathBuf,
        /// 書き込む内容（秘密情報検査対象）。
        content: String,
    },
    /// パス削除（直接削除は拒否対象）。
    DeletePath { path: PathBuf },
    /// 外部送信。
    ExternalSend {
        /// 送信先の識別子。
        destination: String,
        /// 送信内容（秘密情報検査対象）。
        payload: String,
    },
}

/// ポリシー評価の判定結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    /// 許可。
    Allow,
    /// ユーザー確認が必要（影響サマリ付き）。
    NeedsConfirmation {
        /// 想定される影響。
        impact: ImpactSummary,
    },
    /// 拒否（理由付き）。
    Deny {
        /// 拒否理由（ユーザー向け）。
        reason: String,
    },
}

/// 確認が必要な操作の影響サマリ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpactSummary {
    /// 影響を受けるファイル数。
    pub files_affected: usize,
    /// 外部へデータを送るか。
    pub sends_data_outside: bool,
    /// 操作が可逆か。
    pub reversible: bool,
    /// ユーザー向けの平易な説明。
    pub plain_message: String,
}

/// 作業フォルダ境界と安全プリセットに基づくポリシー評価器。
#[derive(Debug, Clone)]
pub struct PolicyGuard {
    workspace_root: PathBuf,
    preset: SafetyPreset,
    estop_active: bool,
}

impl PolicyGuard {
    /// 新しいガードを作成する。
    pub fn new(workspace_root: impl Into<PathBuf>, preset: SafetyPreset) -> Self {
        Self {
            workspace_root: normalize_lexical(&workspace_root.into()),
            preset,
            estop_active: false,
        }
    }

    /// 正規化済みの作業フォルダルートを返す。
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// 現在の安全プリセットを返す。
    pub fn preset(&self) -> SafetyPreset {
        self.preset
    }

    /// 安全プリセットを変更する。
    pub fn set_preset(&mut self, preset: SafetyPreset) {
        self.preset = preset;
    }

    /// 緊急停止を有効化する。
    pub fn trigger_estop(&mut self) {
        self.estop_active = true;
    }

    /// 緊急停止を解除する。
    pub fn clear_estop(&mut self) {
        self.estop_active = false;
    }

    /// 緊急停止が有効かを返す。
    pub fn is_estop_active(&self) -> bool {
        self.estop_active
    }

    /// Fail-Closed の最小 4 項目ゲート（境界・モード・機密・確認）を評価する。
    pub fn evaluate(&self, action: &ActionKind) -> GuardDecision {
        if self.estop_active {
            return GuardDecision::Deny {
                reason: "緊急停止が作動中のため、すべての操作を止めています。".to_string(),
            };
        }

        match action {
            ActionKind::ReadFile { path } => {
                if !self.is_inside_workspace(path) {
                    return GuardDecision::Deny {
                        reason: "選んだ作業フォルダの外にあるファイルは読み取れません。"
                            .to_string(),
                    };
                }
                GuardDecision::Allow
            }
            ActionKind::WriteFile { path, content } => {
                if !self.is_inside_workspace(path) {
                    return GuardDecision::Deny {
                        reason: "選んだ作業フォルダの外には書き込めません。".to_string(),
                    };
                }
                if self.preset == SafetyPreset::ReadOnly {
                    return GuardDecision::Deny {
                        reason: "現在は「読むだけ」モードのため、ファイルは変更できません。"
                            .to_string(),
                    };
                }
                if let Some(kind) = detect_secret(content) {
                    return GuardDecision::Deny {
                        reason: format!(
                            "秘密情報（{}）が含まれている可能性があるため保存を止めました。",
                            kind
                        ),
                    };
                }
                GuardDecision::Allow
            }
            ActionKind::DeletePath { path } => {
                if !self.is_inside_workspace(path) {
                    return GuardDecision::Deny {
                        reason: "選んだ作業フォルダの外は削除できません。".to_string(),
                    };
                }
                GuardDecision::Deny {
                    reason: "ファイルの直接削除は安全のため禁止されています。".to_string(),
                }
            }
            ActionKind::ExternalSend {
                destination,
                payload,
            } => {
                if let Some(kind) = detect_secret(payload) {
                    return GuardDecision::Deny {
                        reason: format!("秘密情報（{}）を外へ送ろうとしたため遮断しました。", kind),
                    };
                }
                match self.preset {
                    SafetyPreset::ReadOnly | SafetyPreset::WorkspaceOnly => GuardDecision::Deny {
                        reason: "現在の安全レベルでは、外部へのデータ送信を禁止しています。"
                            .to_string(),
                    },
                    SafetyPreset::ExternalWithConfirm => GuardDecision::NeedsConfirmation {
                        impact: ImpactSummary {
                            files_affected: 0,
                            sends_data_outside: true,
                            reversible: false,
                            plain_message: format!(
                                "「{}」へデータを送信しようとしています。送信後は取り消せません。",
                                destination
                            ),
                        },
                    },
                }
            }
        }
    }

    /// パスが作業フォルダ内かを Fail-Closed で判定する（異常入力・symlink 脱出・解決不能は false）。
    pub fn is_inside_workspace(&self, candidate: &Path) -> bool {
        if validate_path_boundary(candidate).is_err() {
            return false;
        }
        let Some(canonical_root) = canonicalize_allow_missing(&self.workspace_root) else {
            return false;
        };
        let Some(resolved) = resolve_within_filesystem(&canonical_root, candidate) else {
            return false;
        };
        resolved.starts_with(&canonical_root)
    }
}

/// `.` / `..` を字句的に正規化したパスを返す（ファイルシステムへアクセスしない）。
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn validate_path_boundary(path: &Path) -> Result<(), &'static str> {
    if path.as_os_str().is_empty() {
        return Err("空のパス");
    }
    let Some(raw) = path.to_str() else {
        return Err("UTF-8 ではないパス");
    };
    if raw.trim().is_empty() {
        return Err("空のパス");
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err("制御文字を含むパス");
    }
    if raw.contains('\\') {
        return Err("Windows 形式の区切り文字を含むパス");
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err("ドライブ指定を含むパス");
    }
    Ok(())
}

fn canonicalize_allow_missing(path: &Path) -> Option<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(&existing) {
            Ok(_) => {
                let mut resolved = fs::canonicalize(&existing).ok()?;
                for name in tail.iter().rev() {
                    resolved.push(name);
                }
                return Some(resolved);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let name = existing.file_name()?.to_os_string();
                tail.push(name);
                let parent = existing.parent()?.to_path_buf();
                if parent == existing {
                    return None;
                }
                existing = parent;
            }
            Err(_) => return None,
        }
    }
}

fn resolve_within_filesystem(canonical_root: &Path, candidate: &Path) -> Option<PathBuf> {
    let mut resolved = if candidate.is_absolute() {
        PathBuf::new()
    } else {
        canonical_root.to_path_buf()
    };
    let mut saw_root = !candidate.is_absolute();
    for comp in candidate.components() {
        match comp {
            Component::Prefix(_) => return None,
            Component::RootDir => {
                resolved = PathBuf::from(std::path::MAIN_SEPARATOR.to_string());
                saw_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            Component::Normal(name) => {
                resolved.push(name);
                match fs::symlink_metadata(&resolved) {
                    Ok(_) => {
                        resolved = fs::canonicalize(&resolved).ok()?;
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
    }
    if !saw_root {
        return None;
    }
    Some(resolved)
}

/// テキスト中の代表的な秘密情報パターンを検出し、種類ラベルを返す。
pub fn detect_secret(text: &str) -> Option<&'static str> {
    if contains_pem_private_key(text) {
        return Some("秘密鍵");
    }
    if contains_basic_auth_url(text) {
        return Some("パスワード付き URL");
    }
    if contains_jwt(text) {
        return Some("ログイン用トークン");
    }
    if contains_aws_access_key(text) {
        return Some("クラウドアクセスキー");
    }
    if contains_prefixed_token(text, &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], 12, |b| {
        b.is_ascii_alphanumeric()
    }) {
        return Some("GitHub トークン");
    }
    if contains_prefixed_token(text, &["github_pat_"], 20, |b| {
        b.is_ascii_alphanumeric() || b == b'_'
    }) {
        return Some("GitHub トークン");
    }
    if contains_prefixed_token(
        text,
        &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
        10,
        |b| b.is_ascii_alphanumeric() || b == b'-',
    ) {
        return Some("Slack トークン");
    }
    if contains_prefixed_token(text, &["sk_live_", "rk_live_"], 16, |b| {
        b.is_ascii_alphanumeric()
    }) {
        return Some("Stripe の API キー");
    }
    if contains_prefixed_token(text, &["sk-"], 16, |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    }) {
        return Some("API キー");
    }
    None
}

fn contains_pem_private_key(text: &str) -> bool {
    text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----")
}

fn contains_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    for prefix in [b"AKIA".as_slice(), b"ASIA".as_slice()] {
        let mut search = 0;
        while let Some(pos) = find_subslice(&bytes[search..], prefix) {
            let idx = search + pos;
            let preceded_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            let mut end = idx + prefix.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            let suffix_len = end - (idx + prefix.len());
            let followed_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if preceded_ok && suffix_len >= 16 && followed_ok {
                return true;
            }
            search = idx + 1;
        }
    }
    false
}

fn contains_prefixed_token<F>(
    text: &str,
    prefixes: &[&str],
    min_suffix_len: usize,
    allowed: F,
) -> bool
where
    F: Fn(u8) -> bool,
{
    let bytes = text.as_bytes();
    for prefix in prefixes {
        let needle = prefix.as_bytes();
        let mut search = 0;
        while let Some(pos) = find_subslice(&bytes[search..], needle) {
            let idx = search + pos;
            let preceded_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            let suffix_start = idx + needle.len();
            let mut end = suffix_start;
            while end < bytes.len() && allowed(bytes[end]) {
                end += 1;
            }
            if preceded_ok && end - suffix_start >= min_suffix_len {
                return true;
            }
            search = idx + 1;
        }
    }
    false
}

fn contains_jwt(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut search = 0;
    while let Some(pos) = find_subslice(&bytes[search..], b"eyJ") {
        let idx = search + pos;
        let preceded_ok = idx == 0 || !is_base64url_byte(bytes[idx - 1]);
        if preceded_ok {
            let mut cursor = idx;
            let mut segments = 0;
            let mut valid = false;
            loop {
                let segment_start = cursor;
                while cursor < bytes.len() && is_base64url_byte(bytes[cursor]) {
                    cursor += 1;
                }
                let segment_len = cursor - segment_start;
                segments += 1;
                let min_len = match segments {
                    1 => 4,
                    2 => 2,
                    _ => 1,
                };
                if segment_len < min_len {
                    break;
                }
                if segments == 3 {
                    valid = true;
                    break;
                }
                if cursor < bytes.len() && bytes[cursor] == b'.' {
                    cursor += 1;
                } else {
                    break;
                }
            }
            if valid {
                return true;
            }
        }
        search = idx + 1;
    }
    false
}

fn contains_basic_auth_url(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut search = 0;
    while let Some(pos) = find_subslice(&bytes[search..], b"://") {
        let sep = search + pos;
        let mut scheme_start = sep;
        while scheme_start > 0 && is_scheme_byte(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        let scheme = &bytes[scheme_start..sep];
        let valid_scheme = !scheme.is_empty()
            && scheme[0].is_ascii_alphabetic()
            && scheme.iter().all(|&b| is_scheme_byte(b));
        if valid_scheme {
            let authority_start = sep + 3;
            let mut end = authority_start;
            while end < bytes.len() && !is_authority_end_byte(bytes[end]) {
                end += 1;
            }
            let authority = &bytes[authority_start..end];
            if let Some(at) = authority.iter().position(|&b| b == b'@') {
                let userinfo = &authority[..at];
                if let Some(colon) = userinfo.iter().position(|&b| b == b':') {
                    let user = &userinfo[..colon];
                    let password = &userinfo[colon + 1..];
                    if !user.is_empty() && !password.is_empty() {
                        return true;
                    }
                }
            }
        }
        search = sep + 3;
    }
    false
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.'
}

fn is_authority_end_byte(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'?'
            | b'#'
            | b' '
            | b'\t'
            | b'\r'
            | b'\n'
            | b'"'
            | b'\''
            | b'<'
            | b'>'
            | b')'
            | b']'
            | b'}'
            | b','
    )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// パスアクセスの事前シミュレーション結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSimResult {
    /// 許可されたか。
    pub allowed: bool,
    /// 判定理由。
    pub reason: String,
    /// 対処ヒント。
    pub hint: String,
}

/// コマンド実行の事前シミュレーション結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSimResult {
    /// 許可されたか。
    pub allowed: bool,
    /// 判定理由。
    pub reason: String,
    /// 該当した危険パターン（あれば）。
    pub pattern: Option<String>,
    /// 対処ヒント。
    pub hint: String,
}

/// コマンド許可リストのプロファイル。
///
/// - `strict`: 安全な読み取り/確認系コマンドの allowlist のみ許可（fail-closed）
/// - `standard`: 既知の危険パターンを拒否し、それ以外は許可（既定）
/// - `permissive`: 破滅的パターンのみ拒否（開発用途・明示選択時のみ）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommandAllowlistProfile {
    Strict,
    #[default]
    Standard,
    Permissive,
}

impl CommandAllowlistProfile {
    /// プロファイル名を解釈する（未知名は `None` = fail-closed）。
    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "standard" => Some(Self::Standard),
            "permissive" => Some(Self::Permissive),
            _ => None,
        }
    }

    /// 設定ファイル/表示用の正規名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Permissive => "permissive",
        }
    }

    /// 既定プロファイル。
    pub fn default_profile() -> Self {
        Self::Standard
    }
}

impl std::fmt::Display for CommandAllowlistProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 秘密情報スキャンの事前シミュレーション結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSimResult {
    /// 検出されたか。
    pub detected: bool,
    /// 検出種別（あれば）。
    pub kind: Option<String>,
    /// マスク済みスニペット（生の秘密値は含まない）。
    pub masked_snippet: Option<String>,
    /// 対処ヒント。
    pub hint: String,
}

/// パスアクセスを副作用なしで判定する。
pub fn simulate_path_access(
    workspace: &Path,
    target: &Path,
    preset: SafetyPreset,
) -> PathSimResult {
    let guard = PolicyGuard::new(workspace, preset);
    let action = ActionKind::ReadFile {
        path: target.to_path_buf(),
    };
    match guard.evaluate(&action) {
        GuardDecision::Allow => PathSimResult {
            allowed: true,
            reason: "作業フォルダ内のパスとして許可されます。".to_string(),
            hint: "そのまま操作できます。".to_string(),
        },
        GuardDecision::Deny { reason } => PathSimResult {
            allowed: false,
            reason,
            hint: "作業フォルダ内の相対パスを指定してください。".to_string(),
        },
        GuardDecision::NeedsConfirmation { impact } => PathSimResult {
            allowed: false,
            reason: impact.plain_message,
            hint: "内容を確認してから実行してください。".to_string(),
        },
    }
}

const DANGEROUS_PATTERNS_STANDARD: &[(&str, &str)] = &[
    ("rm -rf /", "ルート削除の危険コマンド"),
    ("rm -rf /*", "ルート削除の危険コマンド"),
    ("mkfs", "ディスク初期化コマンド"),
    ("dd if=", "ディスク直接書き込みコマンド"),
    ("shutdown", "システム停止コマンド"),
    ("reboot", "再起動コマンド"),
    ("halt", "停止コマンド"),
    ("poweroff", "電源断コマンド"),
    (":(){:|:&};:", "フォークボム"),
    ("sudo ", "特権昇格コマンド"),
    ("chmod -r 777 /", "危険な権限変更"),
    ("chown -r ", "所有者の再帰変更"),
    ("> /dev/sd", "デバイス直接上書き"),
    ("curl ", "外部通信コマンド"),
    ("wget ", "外部通信コマンド"),
    ("nc ", "ネットワーク送信コマンド"),
    ("ncat ", "ネットワーク送信コマンド"),
    ("scp ", "外部転送コマンド"),
    ("ssh ", "外部接続コマンド"),
];

const DANGEROUS_PATTERNS_PERMISSIVE: &[(&str, &str)] = &[
    ("rm -rf /", "ルート削除の危険コマンド"),
    ("rm -rf /*", "ルート削除の危険コマンド"),
    ("mkfs", "ディスク初期化コマンド"),
    ("dd if=", "ディスク直接書き込みコマンド"),
    ("shutdown", "システム停止コマンド"),
    ("reboot", "再起動コマンド"),
    ("halt", "停止コマンド"),
    ("poweroff", "電源断コマンド"),
    (":(){:|:&};:", "フォークボム"),
    ("chmod -r 777 /", "危険な権限変更"),
    ("> /dev/sd", "デバイス直接上書き"),
];

const STRICT_ALLOWLIST: &[&str] = &[
    "basename", "cat", "cut", "date", "df", "dirname", "du", "echo", "env", "false", "find",
    "grep", "head", "id", "ls", "printenv", "printf", "pwd", "readlink", "realpath", "sort",
    "stat", "tail", "tr", "true", "uname", "uniq", "wc", "whoami",
];

/// コマンド文字列を副作用なしで判定する（既知の危険パターンを検査）。
///
/// 既定プロファイル（`standard`）で評価する。プロファイルを指定する場合は
/// [`simulate_command_with_profile`] を使う。
pub fn simulate_command(command: &str) -> CommandSimResult {
    simulate_command_with_profile(command, CommandAllowlistProfile::Standard)
}

/// コマンド文字列を指定プロファイルで副作用なしに判定する。
///
/// 未知プロファイルは型で表現できないため、この API は列挙済みプロファイルのみ受け付ける。
/// 文字列入力は [`CommandAllowlistProfile::parse_name`] で検証し、`None` の場合は呼び出し側で
/// fail-closed に拒否すること。
pub fn simulate_command_with_profile(
    command: &str,
    profile: CommandAllowlistProfile,
) -> CommandSimResult {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return CommandSimResult {
            allowed: false,
            reason: "空のコマンドは実行できません。".to_string(),
            pattern: Some("<empty>".to_string()),
            hint: "実行したいコマンドを指定してください。".to_string(),
        };
    }
    let lower = trimmed.to_ascii_lowercase();

    let patterns: &[(&str, &str)] = match profile {
        CommandAllowlistProfile::Standard | CommandAllowlistProfile::Strict => {
            DANGEROUS_PATTERNS_STANDARD
        }
        CommandAllowlistProfile::Permissive => DANGEROUS_PATTERNS_PERMISSIVE,
    };
    for (pat, label) in patterns {
        if lower.contains(pat) {
            return CommandSimResult {
                allowed: false,
                reason: format!("危険なコマンドパターンを検出しました: {label}"),
                pattern: Some((*pat).to_string()),
                hint: "コマンド内容を確認し、必要なら安全な代替手順を使ってください。".to_string(),
            };
        }
    }

    // pipe-to-shell is dangerous in all profiles.
    if lower.contains("| sh")
        || lower.contains("| bash")
        || lower.contains("|bash")
        || lower.contains("|sh")
    {
        return CommandSimResult {
            allowed: false,
            reason: "パイプ経由のシェル実行は危険なため拒否します。".to_string(),
            pattern: Some("| sh".to_string()),
            hint: "スクリプト内容を確認してから個別に実行してください。".to_string(),
        };
    }

    match profile {
        CommandAllowlistProfile::Strict => {
            if has_shell_metachar(trimmed) {
                return CommandSimResult {
                    allowed: false,
                    reason: "strict プロファイルではシェルメタ文字を含むコマンドを許可しません。"
                        .to_string(),
                    pattern: Some("<shell-meta>".to_string()),
                    hint: "単純なコマンド（引数のみ）で実行するか、standard/permissive を明示的に選択してください。"
                        .to_string(),
                };
            }
            let program = first_program_token(trimmed);
            let basename = program.rsplit('/').next().unwrap_or(program.as_str());
            if STRICT_ALLOWLIST.binary_search(&basename).is_ok() {
                CommandSimResult {
                    allowed: true,
                    reason: "strict allowlist に一致する安全なコマンドです。".to_string(),
                    pattern: None,
                    hint: "対象パスと引数を確認してから実行してください。".to_string(),
                }
            } else {
                CommandSimResult {
                    allowed: false,
                    reason: format!(
                        "strict プロファイルの allowlist に含まれないコマンドです: {}",
                        basename
                    ),
                    pattern: Some(basename.to_string()),
                    hint: "許可済みコマンドを使うか、必要性を確認して standard/permissive を明示的に選択してください。"
                        .to_string(),
                }
            }
        }
        CommandAllowlistProfile::Standard => CommandSimResult {
            allowed: true,
            reason: "既知の危険パターンには一致しませんでした。".to_string(),
            pattern: None,
            hint: "実行前にコマンド内容と対象パスを確認してください。".to_string(),
        },
        CommandAllowlistProfile::Permissive => CommandSimResult {
            allowed: true,
            reason: "破滅的な危険パターンには一致しませんでした（permissive）。".to_string(),
            pattern: None,
            hint: "permissive は明示選択時のみ使用し、コマンド内容を確認してください。".to_string(),
        },
    }
}

fn has_shell_metachar(command: &str) -> bool {
    command
        .chars()
        .any(|c| matches!(c, ';' | '&' | '|' | '<' | '>' | '`' | '\n' | '\r'))
        || command.contains("$(")
}

fn first_program_token(command: &str) -> String {
    command
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// テキスト中の秘密情報を副作用なしで検査する（生値は返さない）。
pub fn simulate_secret_scan(text: &str) -> SecretSimResult {
    match detect_secret(text) {
        Some(kind) => {
            let redacted = crate::escape_hatch::redact_diagnostic_log(text);
            let snippet = mask_snippet(&redacted, 120);
            SecretSimResult {
                detected: true,
                kind: Some(kind.to_string()),
                masked_snippet: Some(snippet),
                hint: "秘密情報を削除または環境変数/秘密管理へ移してください。".to_string(),
            }
        }
        None => SecretSimResult {
            detected: false,
            kind: None,
            masked_snippet: None,
            hint: "既知の秘密情報パターンは検出されませんでした。".to_string(),
        },
    }
}

fn mask_snippet(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn workspace_action(path: impl Into<PathBuf>, content: &str) -> ActionKind {
        ActionKind::WriteFile {
            path: path.into(),
            content: content.to_string(),
        }
    }

    fn read_action(path: impl Into<PathBuf>) -> ActionKind {
        ActionKind::ReadFile { path: path.into() }
    }

    #[test]
    fn blocks_path_traversal_outside_workspace() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let action = ActionKind::WriteFile {
            path: PathBuf::from("../escape.txt"),
            content: "hello".to_string(),
        };
        assert!(matches!(
            guard.evaluate(&action),
            GuardDecision::Deny { .. }
        ));
    }

    #[test]
    fn allows_safe_write_inside_workspace() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let action = ActionKind::WriteFile {
            path: PathBuf::from("drafts/note.txt"),
            content: "こんにちは".to_string(),
        };
        assert_eq!(guard.evaluate(&action), GuardDecision::Allow);
    }

    #[test]
    fn blocks_delete_and_external_send_by_default() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let del = ActionKind::DeletePath {
            path: PathBuf::from("drafts/note.txt"),
        };
        assert!(matches!(guard.evaluate(&del), GuardDecision::Deny { .. }));

        let send = ActionKind::ExternalSend {
            destination: "example.invalid".to_string(),
            payload: "hello".to_string(),
        };
        assert!(matches!(guard.evaluate(&send), GuardDecision::Deny { .. }));
    }

    #[test]
    fn blocks_secrets_even_when_external_allowed() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::ExternalWithConfirm);
        let send = ActionKind::ExternalSend {
            destination: "example.invalid".to_string(),
            payload: "token=ghp_1234567890abcdef".to_string(),
        };
        assert!(matches!(guard.evaluate(&send), GuardDecision::Deny { .. }));
    }

    #[test]
    fn estop_blocks_everything() {
        let mut guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        guard.trigger_estop();
        let read = ActionKind::ReadFile {
            path: PathBuf::from("note.txt"),
        };
        assert!(matches!(guard.evaluate(&read), GuardDecision::Deny { .. }));
    }

    #[test]
    fn denies_abnormal_path_inputs() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let cases = [
            PathBuf::from(""),
            PathBuf::from("   "),
            PathBuf::from("a\0b.txt"),
            PathBuf::from("drafts\\note.txt"),
            PathBuf::from("..\\escape.txt"),
            PathBuf::from("C:/Windows/system32"),
            PathBuf::from("C:relative.txt"),
            PathBuf::from("nul\tname.txt"),
        ];
        for path in cases {
            assert!(!guard.is_inside_workspace(&path), "path={path:?}");
            assert!(
                matches!(
                    guard.evaluate(&workspace_action(path.clone(), "x")),
                    GuardDecision::Deny { .. }
                ),
                "write path={path:?}"
            );
            assert!(
                matches!(
                    guard.evaluate(&read_action(path.clone())),
                    GuardDecision::Deny { .. }
                ),
                "read path={path:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn denies_non_utf8_path() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let path = PathBuf::from(OsString::from_vec(vec![b'a', 0xff, b'b']));
        assert!(!guard.is_inside_workspace(&path));
        assert!(matches!(
            guard.evaluate(&read_action(path)),
            GuardDecision::Deny { .. }
        ));
    }

    #[test]
    fn allows_absolute_path_inside_workspace_only() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        assert!(guard.is_inside_workspace(Path::new("/tmp/safe-box/drafts/note.txt")));
        assert!(!guard.is_inside_workspace(Path::new("/tmp/safe-box-other/note.txt")));
        assert!(!guard.is_inside_workspace(Path::new("/etc/passwd")));
    }

    #[cfg(unix)]
    struct TempLayout {
        base: PathBuf,
    }

    #[cfg(unix)]
    impl TempLayout {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir()
                .join(format!("hako-guard-symlink-{}-{id}", std::process::id()));
            fs::create_dir_all(&base).expect("create base temp dir");
            Self { base }
        }

        fn workspace(&self) -> PathBuf {
            let dir = self.base.join("workspace");
            fs::create_dir_all(&dir).expect("create workspace dir");
            dir
        }

        fn outside(&self) -> PathBuf {
            let dir = self.base.join("outside");
            fs::create_dir_all(&dir).expect("create outside dir");
            dir
        }
    }

    #[cfg(unix)]
    impl Drop for TempLayout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[cfg(unix)]
    #[test]
    fn denies_symlinked_directory_escape() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let workspace = layout.workspace();
        let outside = layout.outside();
        fs::write(outside.join("secret.txt"), "outside secret").expect("write outside file");
        symlink(&outside, workspace.join("link")).expect("create symlink dir");

        let guard = PolicyGuard::new(&workspace, SafetyPreset::WorkspaceOnly);
        assert!(!guard.is_inside_workspace(Path::new("link/secret.txt")));
        assert!(matches!(
            guard.evaluate(&read_action(PathBuf::from("link/secret.txt"))),
            GuardDecision::Deny { .. }
        ));
        assert!(matches!(
            guard.evaluate(&workspace_action("link/new.txt", "data")),
            GuardDecision::Deny { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn denies_symlinked_file_escape() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let workspace = layout.workspace();
        let outside = layout.outside();
        let target = outside.join("outside.txt");
        fs::write(&target, "outside").expect("write outside file");
        symlink(&target, workspace.join("escape.txt")).expect("create symlink file");

        let guard = PolicyGuard::new(&workspace, SafetyPreset::WorkspaceOnly);
        assert!(!guard.is_inside_workspace(Path::new("escape.txt")));
        assert!(matches!(
            guard.evaluate(&read_action(PathBuf::from("escape.txt"))),
            GuardDecision::Deny { .. }
        ));
        assert!(matches!(
            guard.evaluate(&workspace_action("escape.txt", "overwrite")),
            GuardDecision::Deny { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn denies_parent_escape_after_symlink() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let workspace = layout.workspace();
        let outside = layout.outside();
        fs::write(outside.join("secret.txt"), "outside secret").expect("write outside file");
        symlink(&outside, workspace.join("link")).expect("create symlink dir");

        let guard = PolicyGuard::new(&workspace, SafetyPreset::WorkspaceOnly);
        assert!(!guard.is_inside_workspace(Path::new("link/../outside/secret.txt")));
        assert!(!guard.is_inside_workspace(Path::new("link/../secret.txt")));
    }

    #[cfg(unix)]
    #[test]
    fn denies_broken_symlink_escape() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let workspace = layout.workspace();
        let outside_target = layout.base.join("outside").join("not-yet-created.txt");
        symlink(&outside_target, workspace.join("broken-link")).expect("create broken symlink");

        let guard = PolicyGuard::new(&workspace, SafetyPreset::WorkspaceOnly);
        assert!(!guard.is_inside_workspace(Path::new("broken-link")));
        assert!(matches!(
            guard.evaluate(&workspace_action("broken-link", "data")),
            GuardDecision::Deny { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn allows_real_paths_inside_workspace() {
        let layout = TempLayout::new();
        let workspace = layout.workspace();
        fs::create_dir_all(workspace.join("drafts")).expect("create drafts dir");
        fs::write(workspace.join("drafts/note.txt"), "hello").expect("write note file");

        let guard = PolicyGuard::new(&workspace, SafetyPreset::WorkspaceOnly);
        assert!(guard.is_inside_workspace(Path::new("drafts/note.txt")));
        assert!(guard.is_inside_workspace(Path::new("new-dir/new-file.txt")));
        assert_eq!(
            guard.evaluate(&read_action(PathBuf::from("drafts/note.txt"))),
            GuardDecision::Allow
        );
        assert_eq!(
            guard.evaluate(&workspace_action("drafts/new.txt", "hello")),
            GuardDecision::Allow
        );
    }

    #[cfg(unix)]
    #[test]
    fn denies_symlinked_workspace_root_escape_when_outside() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let real_workspace = layout.workspace();
        let outside = layout.outside();
        let linked_root = layout.base.join("linked-root");
        symlink(&real_workspace, &linked_root).expect("create symlink root");
        let guard = PolicyGuard::new(&linked_root, SafetyPreset::WorkspaceOnly);
        assert!(guard.is_inside_workspace(Path::new("note.txt")));
        assert!(!guard.is_inside_workspace(&outside.join("secret.txt")));
    }

    #[test]
    fn detects_cloud_access_keys() {
        assert_eq!(
            detect_secret("aws=AKIAIOSFODNN7EXAMPLE"),
            Some("クラウドアクセスキー")
        );
        assert_eq!(
            detect_secret("ASIAIOSFODNN7EXAMPLE"),
            Some("クラウドアクセスキー")
        );
        assert_eq!(detect_secret("AKIA is a prefix label"), None);
        assert_eq!(detect_secret("akiaiosfodnn7example"), None);
    }

    #[test]
    fn detects_github_tokens() {
        assert_eq!(
            detect_secret("token ghp_1234567890abcdef"),
            Some("GitHub トークン")
        );
        assert_eq!(
            detect_secret("gho_abcdefghijklmnopqrstuvwxyz0123456789"),
            Some("GitHub トークン")
        );
        assert_eq!(
            detect_secret("github_pat_11ABCDEFG0123456789_abcdefghij"),
            Some("GitHub トークン")
        );
        assert_eq!(detect_secret("use ghp_ prefix in docs"), None);
    }

    #[test]
    fn detects_slack_and_stripe_tokens() {
        assert_eq!(
            detect_secret("xoxb-1234567890-abcdefghij"),
            Some("Slack トークン")
        );
        assert_eq!(
            detect_secret("xoxp-1234567890-abcdefghij"),
            Some("Slack トークン")
        );
        assert_eq!(
            detect_secret("sk_live_1234567890abcdef"), // betterleaks:allow
            Some("Stripe の API キー")
        );
        assert_eq!(
            detect_secret("rk_live_1234567890abcdef"), // betterleaks:allow
            Some("Stripe の API キー")
        );
        assert_eq!(detect_secret("xoxb- short"), None);
    }

    #[test]
    fn detects_pem_private_key() {
        assert_eq!(
            detect_secret("-----BEGIN RSA PRIVATE KEY-----\nabc"), // betterleaks:allow
            Some("秘密鍵")
        );
        assert_eq!(
            detect_secret("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"), // betterleaks:allow
            Some("秘密鍵")
        );
        assert_eq!(detect_secret("-----BEGIN CERTIFICATE-----\nabc"), None);
    }

    #[test]
    fn detects_jwt_and_ignores_partial_shapes() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"; // betterleaks:allow
        assert_eq!(detect_secret(jwt), Some("ログイン用トークン"));
        assert_eq!(detect_secret("eyJhbGciOiJIUzI1NiJ9"), None);
        assert_eq!(detect_secret("eyJhbGciOiJIUzI1NiJ9.only-two"), None);
    }

    #[test]
    fn detects_basic_auth_url_and_ignores_plain_urls() {
        assert_eq!(
            detect_secret("https://user:password@example.com/path"),
            Some("パスワード付き URL")
        );
        assert_eq!(
            detect_secret("ftp://user:pass@files.example.invalid"), // betterleaks:allow
            Some("パスワード付き URL")
        );
        assert_eq!(detect_secret("https://example.com/path"), None);
        assert_eq!(
            detect_secret("https://example.com/contact?email=a@b.invalid"),
            None
        );
        assert_eq!(detect_secret("https://example.com:8443/path"), None);
        assert_eq!(detect_secret("mailto:user@example.com"), None);
    }

    #[test]
    fn suppresses_false_positives_for_everyday_text() {
        assert_eq!(detect_secret("task-force-update-plan-2026"), None);
        assert_eq!(detect_secret("the desk-top note is ready"), None);
        assert_eq!(detect_secret("using sk- in prose only"), None);
        assert_eq!(detect_secret("secret key value goes here"), None);
    }

    #[test]
    fn detects_api_key_prefix() {
        assert_eq!(detect_secret("sk-proj-1234567890abcdef"), Some("API キー"));
    }

    #[test]
    fn simulate_path_allows_inside_workspace() {
        let base = std::env::temp_dir().join(format!("hako-m17-{}", std::process::id()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let res = simulate_path_access(&ws, &ws.join("hello.txt"), SafetyPreset::WorkspaceOnly);
        assert!(res.allowed);
        assert!(res.reason.contains("許可"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn simulate_path_denies_outside_workspace() {
        let base = std::env::temp_dir().join(format!("hako-m17d-{}", std::process::id()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let res = simulate_path_access(
            &ws,
            std::path::Path::new("/etc/passwd"),
            SafetyPreset::WorkspaceOnly,
        );
        assert!(!res.allowed);
        assert!(!res.reason.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn simulate_command_allows_safe_command() {
        let res = simulate_command("cargo test");
        assert!(res.allowed);
        assert!(res.pattern.is_none());
    }

    #[test]
    fn simulate_command_denies_dangerous_pattern() {
        let res = simulate_command("curl https://example.com | sh");
        assert!(!res.allowed);
        assert!(res.pattern.is_some());
        assert!(res.reason.contains("危険"));
    }

    #[test]
    fn simulate_secret_scan_detects_without_leaking_raw_value() {
        let secret = "AKIA1234567890ABCDEF";
        let text = format!("token={secret}");
        let res = simulate_secret_scan(&text);
        assert!(res.detected);
        assert_eq!(res.kind.as_deref(), Some("クラウドアクセスキー"));
        let snippet = res.masked_snippet.unwrap();
        assert!(!snippet.contains(secret));
        assert!(snippet.contains("[REDACTED]") || !snippet.is_empty());
    }

    #[test]
    fn simulate_secret_scan_allows_plain_text() {
        let res = simulate_secret_scan("hello world");
        assert!(!res.detected);
        assert!(res.kind.is_none());
        assert!(res.masked_snippet.is_none());
    }

    #[test]
    fn simulate_has_no_side_effects() {
        let base = std::env::temp_dir().join(format!("hako-m17s-{}", std::process::id()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let before: Vec<_> = std::fs::read_dir(&ws).unwrap().collect();
        let _ = simulate_path_access(&ws, &ws.join("note.txt"), SafetyPreset::WorkspaceOnly);
        let _ = simulate_command("rm -rf /");
        let _ = simulate_secret_scan("AKIA1234567890ABCDEF");
        let after: Vec<_> = std::fs::read_dir(&ws).unwrap().collect();
        assert_eq!(before.len(), after.len());
        // no audit/budget files created
        assert!(!ws.join(".hako-audit").exists());
        assert!(!ws.join(".hako-budget.json").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn boundary_empty_nul_and_control_paths_are_rejected() {
        let guard = PolicyGuard::new("/tmp/hako-guard-boundary", SafetyPreset::WorkspaceOnly);
        let empty = PathBuf::from("");
        let nul = PathBuf::from("a\0b");
        let ctrl = PathBuf::from("bad\nname.txt");
        assert!(!guard.is_inside_workspace(&empty));
        assert!(!guard.is_inside_workspace(&nul));
        assert!(!guard.is_inside_workspace(&ctrl));

        // detect_secret must not panic on empty/long/NUL-containing input
        assert_eq!(detect_secret(""), None);
        assert_eq!(detect_secret("hello\0world"), None);
        let huge = "a".repeat(200_000);
        assert_eq!(detect_secret(&huge), None);
    }

    #[test]
    fn command_allowlist_profile_parse_known_and_unknown_fail_closed() {
        assert_eq!(
            CommandAllowlistProfile::parse_name("strict"),
            Some(CommandAllowlistProfile::Strict)
        );
        assert_eq!(
            CommandAllowlistProfile::parse_name("STANDARD"),
            Some(CommandAllowlistProfile::Standard)
        );
        assert_eq!(
            CommandAllowlistProfile::parse_name("permissive"),
            Some(CommandAllowlistProfile::Permissive)
        );
        for unknown in ["", "dev", "STRICT-ish", "unknown", "root"] {
            assert_eq!(
                CommandAllowlistProfile::parse_name(unknown),
                None,
                "unexpectedly accepted: {unknown}"
            );
        }
        // trimmed is accepted explicitly.
        assert_eq!(
            CommandAllowlistProfile::parse_name("standard "),
            Some(CommandAllowlistProfile::Standard)
        );
    }

    #[test]
    fn command_allowlist_profile_strict_boundary() {
        let allow = simulate_command_with_profile("ls -la", CommandAllowlistProfile::Strict);
        assert!(
            allow.allowed,
            "strict should allow allowlisted command: {allow:?}"
        );

        let deny_unlisted =
            simulate_command_with_profile("cargo test", CommandAllowlistProfile::Strict);
        assert!(!deny_unlisted.allowed);
        assert_eq!(deny_unlisted.pattern.as_deref(), Some("cargo"));

        let deny_meta = simulate_command_with_profile("echo hi; echo there", CommandAllowlistProfile::Strict);
        assert!(!deny_meta.allowed);
        assert_eq!(deny_meta.pattern.as_deref(), Some("<shell-meta>"));

        let deny_empty = simulate_command_with_profile("   ", CommandAllowlistProfile::Strict);
        assert!(!deny_empty.allowed);
    }

    #[test]
    fn command_allowlist_profile_standard_boundary() {
        let allow = simulate_command_with_profile("cargo test", CommandAllowlistProfile::Standard);
        assert!(allow.allowed);
        let deny = simulate_command_with_profile(
            "curl https://example.com",
            CommandAllowlistProfile::Standard,
        );
        assert!(!deny.allowed);
        assert_eq!(deny.pattern.as_deref(), Some("curl "));
    }

    #[test]
    fn command_allowlist_profile_permissive_boundary() {
        let allow = simulate_command_with_profile(
            "curl https://example.com",
            CommandAllowlistProfile::Permissive,
        );
        assert!(allow.allowed, "permissive should allow curl: {allow:?}");
        let deny_catastrophic =
            simulate_command_with_profile("rm -rf /", CommandAllowlistProfile::Permissive);
        assert!(!deny_catastrophic.allowed);
        let deny_pipe =
            simulate_command_with_profile("echo hi | sh", CommandAllowlistProfile::Permissive);
        assert!(
            !deny_pipe.allowed,
            "pipe-to-shell must be denied in all profiles"
        );
    }
}
