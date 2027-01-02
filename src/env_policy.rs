//! 子プロセスへ渡す環境変数のポリシーフィルタ。
//!
//! 許可/拒否/接頭辞・接尾辞ルールで判定し、危険変数・制御文字・NULを fail-closed で遮断する。

use std::fmt;

/// フィルタ結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFilterReport {
    /// 許可された環境変数（正規化キー, 値）。キーで決定論的ソート済み。
    pub allowed: Vec<(String, String)>,
    /// 遮断された環境変数。
    pub blocked: Vec<BlockedEnv>,
}

/// 遮断エントリ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedEnv {
    pub key: String,
    pub reason: BlockReason,
}

/// 遮断理由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
    DenyExact,
    DenyPrefix(String),
    DenySuffix(String),
    NotAllowlisted,
    InvalidName(String),
    InvalidValue(String),
}

impl fmt::Display for BlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockReason::DenyExact => write!(f, "明示的拒否リストに一致"),
            BlockReason::DenyPrefix(p) => write!(f, "危険な接頭辞に一致: {p}"),
            BlockReason::DenySuffix(s) => write!(f, "危険な接尾辞に一致: {s}"),
            BlockReason::NotAllowlisted => write!(f, "許可リストに含まれない"),
            BlockReason::InvalidName(msg) => write!(f, "不正な変数名: {msg}"),
            BlockReason::InvalidValue(msg) => write!(f, "不正な値: {msg}"),
        }
    }
}

/// 環境変数ポリシー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvPolicy {
    /// 許可する正規化キー（空なら allowlist 無効=denyルールのみ適用）。
    pub allow_exact: Vec<String>,
    /// 明示拒否キー（正規化済み）。
    pub deny_exact: Vec<String>,
    /// 拒否する接頭辞（正規化済み）。
    pub deny_prefixes: Vec<String>,
    /// 拒否する接尾辞（正規化済み）。
    pub deny_suffixes: Vec<String>,
    /// allow_exact が空のとき、denyルールに該当しなければ許可する。
    pub allow_when_no_allowlist: bool,
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            allow_exact: Vec::new(),
            deny_exact: vec![
                "PATH".into(), // 子プロセスへは明示指定を推奨。既定では通さない。
                "LD_PRELOAD".into(),
                "LD_LIBRARY_PATH".into(),
                "DYLD_INSERT_LIBRARIES".into(),
                "DYLD_LIBRARY_PATH".into(),
                "BASH_ENV".into(),
                "ENV".into(),
                "IFS".into(),
                "GITHUB_TOKEN".into(),
                "AWS_ACCESS_KEY_ID".into(),
                "AWS_SECRET_ACCESS_KEY".into(),
                "AWS_SESSION_TOKEN".into(),
            ],
            deny_prefixes: vec![
                "LD_".into(),
                "DYLD_".into(),
                "AWS_".into(),
                "GCP_".into(),
                "AZURE_".into(),
                "GOOGLE_".into(),
            ],
            deny_suffixes: vec![
                "_TOKEN".into(),
                "_SECRET".into(),
                "_KEY".into(),
                "_PASSWORD".into(),
                "_CREDENTIAL".into(),
                "_CREDS".into(),
            ],
            allow_when_no_allowlist: true,
        }
    }
}

impl EnvPolicy {
    /// allowlist モードを作る（指定キーのみ許可）。危険ルールも併用される。
    pub fn allowlist<I, S>(keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allow_exact: Vec<String> = keys
            .into_iter()
            .map(|s| normalize_key(s.as_ref()))
            .collect();
        allow_exact.sort();
        allow_exact.dedup();
        Self {
            allow_exact,
            allow_when_no_allowlist: false,
            ..Self::default()
        }
    }

    /// 環境変数一覧をフィルタする。
    pub fn filter<I, K, V>(&self, vars: I) -> EnvFilterReport
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut allowed = Vec::new();
        let mut blocked = Vec::new();
        for (k, v) in vars {
            let raw_key = k.as_ref();
            let raw_val = v.as_ref();
            let norm = normalize_key(raw_key);
            if let Some(reason) = invalid_name_reason(raw_key, &norm) {
                blocked.push(BlockedEnv {
                    key: raw_key.to_string(),
                    reason,
                });
                continue;
            }
            if let Some(reason) = invalid_value_reason(raw_val) {
                blocked.push(BlockedEnv {
                    key: norm.clone(),
                    reason,
                });
                continue;
            }
            if let Some(reason) = self.deny_reason(&norm) {
                blocked.push(BlockedEnv { key: norm, reason });
                continue;
            }
            if !self.allow_exact.is_empty() {
                if !self.allow_exact.binary_search(&norm).is_ok() {
                    blocked.push(BlockedEnv {
                        key: norm,
                        reason: BlockReason::NotAllowlisted,
                    });
                    continue;
                }
            } else if !self.allow_when_no_allowlist {
                blocked.push(BlockedEnv {
                    key: norm,
                    reason: BlockReason::NotAllowlisted,
                });
                continue;
            }
            allowed.push((norm, raw_val.to_string()));
        }
        allowed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        allowed.dedup_by(|a, b| a.0 == b.0); // 同一キーは先勝ちを維持したいがsort後なので先頭を残す
                                             // dedup_by keeps first; but sort merged order; to keep deterministic "first wins" we need stable handling.
                                             // Simpler: stable by key using manual dedup that keeps earliest original? sort_by is stable in Rust.
                                             // We already pushed in order then sorted (stable). dedup_by keeps first of run => earliest after stable sort = earliest original among equal keys.
        blocked.sort_by(|a, b| {
            a.key
                .cmp(&b.key)
                .then_with(|| a.reason.to_string().cmp(&b.reason.to_string()))
        });
        EnvFilterReport { allowed, blocked }
    }

    fn deny_reason(&self, norm_key: &str) -> Option<BlockReason> {
        if self.deny_exact.iter().any(|k| k == norm_key) {
            return Some(BlockReason::DenyExact);
        }
        for p in &self.deny_prefixes {
            if norm_key.starts_with(p.as_str()) {
                return Some(BlockReason::DenyPrefix(p.clone()));
            }
        }
        for s in &self.deny_suffixes {
            if norm_key.ends_with(s.as_str()) {
                return Some(BlockReason::DenySuffix(s.clone()));
            }
        }
        None
    }
}

/// キーをASCII大文字へ正規化（決定論性・比較用）。
pub fn normalize_key(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

fn invalid_name_reason(raw: &str, norm: &str) -> Option<BlockReason> {
    if raw.is_empty() {
        return Some(BlockReason::InvalidName("空のキー".to_string()));
    }
    if raw.bytes().any(|b| b == 0) {
        return Some(BlockReason::InvalidName("NULを含む".to_string()));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Some(BlockReason::InvalidName("制御文字を含む".to_string()));
    }
    if raw.contains('=') {
        return Some(BlockReason::InvalidName("'=' を含む".to_string()));
    }
    // 正規化後も英数字/underscoreのみ許可（環境変数名として安全な形）
    if !norm
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Some(BlockReason::InvalidName(
            "英数字とアンダースコア以外を含む".to_string(),
        ));
    }
    if norm.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
        return Some(BlockReason::InvalidName("数字始まり".to_string()));
    }
    None
}

fn invalid_value_reason(raw: &str) -> Option<BlockReason> {
    if raw.bytes().any(|b| b == 0) {
        return Some(BlockReason::InvalidValue("NULを含む".to_string()));
    }
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Some(BlockReason::InvalidValue("制御文字を含む".to_string()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_safe_vars_and_sorts_deterministically() {
        let p = EnvPolicy::default();
        let report = p.filter(vec![
            ("LANG", "ja_JP.UTF-8"),
            ("HOME", "/home/user"),
            ("CARGO_TERM_COLOR", "always"),
        ]);
        assert!(report.blocked.is_empty());
        assert_eq!(
            report.allowed,
            vec![
                ("CARGO_TERM_COLOR".to_string(), "always".to_string()),
                ("HOME".to_string(), "/home/user".to_string()),
                ("LANG".to_string(), "ja_JP.UTF-8".to_string()),
            ]
        );
    }

    #[test]
    fn blocks_dangerous_exact_and_suffix_prefix() {
        let p = EnvPolicy::default();
        let report = p.filter(vec![
            ("GITHUB_TOKEN", "abc"),
            ("MY_SECRET", "x"),
            ("AWS_SESSION_TOKEN", "y"),
            ("SOMETHING_KEY", "z"),
            ("LD_PRELOAD", "/tmp/x.so"),
            ("DYLD_INSERT_LIBRARIES", "/tmp/x.dylib"),
        ]);
        assert!(report.allowed.is_empty());
        assert!(report.blocked.iter().any(|b| b.key == "GITHUB_TOKEN"));
        assert!(report
            .blocked
            .iter()
            .any(|b| b.key == "MY_SECRET" && matches!(b.reason, BlockReason::DenySuffix(_))));
        assert!(report.blocked.iter().any(|b| b.key == "LD_PRELOAD"));
        assert!(report
            .blocked
            .iter()
            .any(|b| b.key == "DYLD_INSERT_LIBRARIES"));
    }

    #[test]
    fn blocks_prefix_bypass_attempt_with_case_and_spacing_rules() {
        let p = EnvPolicy::default();
        // lowercase prefix bypass attempt should be normalized and blocked
        let report = p.filter(vec![
            ("ld_preload", "/tmp/evil.so"),
            ("dyld_force_flat_namespace", "1"),
            ("aws_profile", "prod"),
        ]);
        assert!(report.allowed.is_empty());
        assert!(report.blocked.iter().all(|b| matches!(
            b.reason,
            BlockReason::DenyExact | BlockReason::DenyPrefix(_) | BlockReason::DenySuffix(_)
        )));
        // odd name with '=' is invalid
        let report2 = p.filter(vec![("LD_PRELOAD=oops", "x")]);
        assert_eq!(report2.allowed.len(), 0);
        assert!(matches!(
            report2.blocked[0].reason,
            BlockReason::InvalidName(_)
        ));
    }

    #[test]
    fn rejects_control_chars_and_nul() {
        let p = EnvPolicy::default();
        let nul_key = format!("BAD{}KEY", '\0');
        let nul_val = format!("ok{}bad", '\0');
        let report = p.filter(vec![
            (nul_key.as_str(), "v"),
            ("GOOD", nul_val.as_str()),
            ("BAD\nNAME", "v"),
            ("ALSO_BAD", "line1\nline2"),
        ]);
        assert!(report.allowed.is_empty());
        assert!(report
            .blocked
            .iter()
            .any(|b| matches!(b.reason, BlockReason::InvalidName(_))));
        assert!(report
            .blocked
            .iter()
            .any(|b| matches!(b.reason, BlockReason::InvalidValue(_))));
    }

    #[test]
    fn empty_env_and_allowlist_mode() {
        let p = EnvPolicy::default();
        let report = p.filter(Vec::<(String, String)>::new());
        assert!(report.allowed.is_empty());
        assert!(report.blocked.is_empty());

        let allow = EnvPolicy::allowlist(["HOME", "LANG"]);
        let report2 = allow.filter(vec![("HOME", "/h"), ("PATH", "/bin"), ("LANG", "C")]);
        assert_eq!(
            report2.allowed,
            vec![("HOME".into(), "/h".into()), ("LANG".into(), "C".into())]
        );
        assert!(report2.blocked.iter().any(|b| b.key == "PATH"));
    }
}
