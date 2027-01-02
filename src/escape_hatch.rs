//! タスクのウォッチドッグ監視と復旧選択の状態機械。

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::guard;

/// `DEFAULT_TIMEOUT_SECS` 定数。
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// `REDACTED` 定数。
pub const REDACTED: &str = "[REDACTED]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// `WatchdogState` 列挙型。
pub enum WatchdogState {
    Active,
    AutoPaused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `TaskWatchdog` 構造体。
pub struct TaskWatchdog {
    last_heartbeat_secs: u64,
    timeout_secs: u64,
    state: WatchdogState,
}

impl TaskWatchdog {
    /// `new` を処理する。
    pub fn new(timeout_secs: u64) -> Self {
        let now = current_unix_secs();
        Self {
            last_heartbeat_secs: now,
            timeout_secs: timeout_secs.max(1),
            state: WatchdogState::Active,
        }
    }

    /// `with_last_heartbeat` を処理する。
    pub fn with_last_heartbeat(last_heartbeat_secs: u64, timeout_secs: u64) -> Self {
        Self {
            last_heartbeat_secs,
            timeout_secs: timeout_secs.max(1),
            state: WatchdogState::Active,
        }
    }

    /// `from_timestamps` を処理する。
    pub fn from_timestamps(last_heartbeat_secs: u64, timeout_secs: u64) -> Self {
        Self::with_last_heartbeat(last_heartbeat_secs, timeout_secs)
    }

    /// `last_heartbeat_secs` を処理する。
    pub fn last_heartbeat_secs(&self) -> u64 {
        self.last_heartbeat_secs
    }

    /// `timeout_secs` を処理する。
    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }

    /// `state` を処理する。
    pub fn state(&self) -> WatchdogState {
        self.state
    }

    /// `is_auto_paused` を処理する。
    pub fn is_auto_paused(&self) -> bool {
        self.state == WatchdogState::AutoPaused
    }

    /// `heartbeat` を処理する。
    pub fn heartbeat(&mut self, now_secs: u64) {
        self.last_heartbeat_secs = now_secs;
        self.state = WatchdogState::Active;
    }

    /// `heartbeat_at` を処理する。
    pub fn heartbeat_at(&mut self, now_secs: u64) {
        self.heartbeat(now_secs);
    }

    /// `heartbeat_now` を処理する。
    pub fn heartbeat_now(&mut self) {
        self.heartbeat(current_unix_secs());
    }

    /// 無応答が閾値以上なら AutoPaused へ遷移し、現在状態を返す。
    pub fn check(&mut self, now_secs: u64) -> WatchdogState {
        let elapsed = now_secs.saturating_sub(self.last_heartbeat_secs);
        if elapsed >= self.timeout_secs {
            self.state = WatchdogState::AutoPaused;
        }
        self.state
    }

    /// `check_at` を処理する。
    pub fn check_at(&mut self, now_secs: u64) -> WatchdogState {
        self.check(now_secs)
    }

    /// `check_now` を処理する。
    pub fn check_now(&mut self) -> WatchdogState {
        self.check(current_unix_secs())
    }

    /// `resume` を処理する。
    pub fn resume(&mut self, now_secs: u64) {
        self.heartbeat(now_secs);
    }
}

impl Default for TaskWatchdog {
    fn default() -> Self {
        Self::new(DEFAULT_TIMEOUT_SECS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// `RecoveryChoice` 列挙型。
pub enum RecoveryChoice {
    Retry,
    ChangeInstruction,
    RestoreAndExit,
}

impl RecoveryChoice {
    /// `label` を処理する。
    pub fn label(self) -> &'static str {
        match self {
            RecoveryChoice::Retry => "やり直す",
            RecoveryChoice::ChangeInstruction => "指示を変える",
            RecoveryChoice::RestoreAndExit => "元に戻して終了",
        }
    }

    /// `requires_restore` を処理する。
    pub fn requires_restore(self) -> bool {
        self == RecoveryChoice::RestoreAndExit
    }

    /// `requires_new_instruction` を処理する。
    pub fn requires_new_instruction(self) -> bool {
        self == RecoveryChoice::ChangeInstruction
    }

    /// `apply_to` を処理する。
    pub fn apply_to(self, state: RecoveryState) -> Result<RecoveryState, RecoveryError> {
        if state != RecoveryState::AutoPaused {
            return Err(RecoveryError::NotAutoPaused { current: state });
        }
        Ok(match self {
            RecoveryChoice::Retry => RecoveryState::Resumed,
            RecoveryChoice::ChangeInstruction => RecoveryState::AwaitingInstruction,
            RecoveryChoice::RestoreAndExit => RecoveryState::RestoredAndExited,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// `RecoveryState` 列挙型。
pub enum RecoveryState {
    Active,
    AutoPaused,
    Resumed,
    AwaitingInstruction,
    RestoredAndExited,
}

impl RecoveryState {
    /// `is_paused` を処理する。
    pub fn is_paused(self) -> bool {
        self == RecoveryState::AutoPaused
    }

    /// `is_terminal` を処理する。
    pub fn is_terminal(self) -> bool {
        self == RecoveryState::RestoredAndExited
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `RecoveryError` 列挙型。
pub enum RecoveryError {
    NotAutoPaused { current: RecoveryState },
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoveryError::NotAutoPaused { current } => write!(
                formatter,
                "自動一時停止中ではないためリカバリを選択できません（現在: {:?}）",
                current
            ),
        }
    }
}

impl std::error::Error for RecoveryError {}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `RecoveryHandler` 構造体。
pub struct RecoveryHandler {
    state: RecoveryState,
}

impl RecoveryHandler {
    /// `new` を処理する。
    pub fn new() -> Self {
        Self {
            state: RecoveryState::Active,
        }
    }

    /// `from_state` を処理する。
    pub fn from_state(state: RecoveryState) -> Self {
        Self { state }
    }

    /// `state` を処理する。
    pub fn state(&self) -> RecoveryState {
        self.state
    }

    /// `mark_auto_paused` を処理する。
    pub fn mark_auto_paused(&mut self) {
        self.state = RecoveryState::AutoPaused;
    }

    /// `apply` を処理する。
    pub fn apply(&mut self, choice: RecoveryChoice) -> Result<RecoveryState, RecoveryError> {
        let next = choice.apply_to(self.state)?;
        self.state = next;
        Ok(next)
    }
}

impl Default for RecoveryHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// `handle_recovery_choice` を処理する。
pub fn handle_recovery_choice(
    choice: RecoveryChoice,
    state: RecoveryState,
) -> Result<RecoveryState, RecoveryError> {
    choice.apply_to(state)
}

/// 診断ログから秘密情報・メール・ホームパスを `[REDACTED]` に置換する。
pub fn redact_diagnostic_log(input: &str) -> String {
    let without_pem = mask_pem_blocks(input);
    let mut lines = Vec::new();
    for line in without_pem.split('\n') {
        let masked = mask_basic_auth_urls(line);
        let masked = mask_home_paths(&masked);
        let masked = mask_emails(&masked);
        let masked = mask_authorization_schemes(&masked);
        let masked = mask_key_values(&masked);
        let masked = mask_known_tokens(&masked);
        let masked = mask_guard_detected_tokens(&masked);
        lines.push(masked);
    }
    lines.join("\n")
}

fn mask_pem_blocks(input: &str) -> String {
    let mut ranges = Vec::new();
    let mut search = 0;
    while let Some(pos) = find_subslice(input.as_bytes(), b"-----BEGIN ", search) {
        let start = pos;
        let header_end = input[start..]
            .find('\n')
            .map(|offset| start + offset)
            .unwrap_or(input.len());
        let header = &input[start..header_end];
        if !header.contains("PRIVATE KEY") {
            search = start + "-----BEGIN ".len();
            continue;
        }
        let end = match input[header_end..].find("-----END ") {
            Some(offset) => {
                let end_start = header_end + offset;
                input[end_start..]
                    .find('\n')
                    .map(|line_offset| end_start + line_offset)
                    .unwrap_or(input.len())
            }
            None => input.len(),
        };
        ranges.push((start, end));
        search = end;
    }
    apply_ranges(input, ranges)
}

fn mask_basic_auth_urls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    let mut search = 0;
    while let Some(pos) = find_subslice(bytes, b"://", search) {
        let sep = pos;
        let mut scheme_start = sep;
        while scheme_start > 0 && is_scheme_byte(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        let scheme_ok = scheme_start < sep && bytes[scheme_start].is_ascii_alphabetic();
        if scheme_ok {
            let authority_start = sep + 3;
            let mut authority_end = authority_start;
            while authority_end < bytes.len() && !is_authority_end_byte(bytes[authority_end]) {
                authority_end += 1;
            }
            if let Some(at_offset) = bytes[authority_start..authority_end]
                .iter()
                .position(|&byte| byte == b'@')
            {
                let at = authority_start + at_offset;
                let userinfo = &bytes[authority_start..at];
                if let Some(colon) = userinfo.iter().position(|&byte| byte == b':') {
                    if colon > 0 && colon + 1 < userinfo.len() {
                        ranges.push((authority_start, at));
                    }
                }
            }
        }
        search = sep + 3;
    }
    apply_ranges(input, ranges)
}

fn mask_home_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    for prefix in ["/home/", "/Users/"] {
        let mut search = 0;
        while let Some(pos) = find_subslice(bytes, prefix.as_bytes(), search) {
            if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
                search = pos + 1;
                continue;
            }
            let mut end = pos + prefix.len();
            while end < bytes.len() && !is_path_end_byte(bytes[end]) {
                end += 1;
            }
            if end > pos + prefix.len() {
                ranges.push((pos, end));
            }
            search = end.max(pos + 1);
        }
    }
    let mut search = 0;
    while let Some(pos) = find_subslice(bytes, b"~/", search) {
        if pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() {
            let mut end = pos + 2;
            while end < bytes.len() && !is_path_end_byte(bytes[end]) {
                end += 1;
            }
            if end > pos + 2 {
                ranges.push((pos, end));
            }
            search = end.max(pos + 1);
        } else {
            search = pos + 1;
        }
    }
    for marker in [b"Users\\".as_slice(), b"Users/".as_slice()] {
        let mut search = 0;
        while let Some(pos) = find_subslice_ignore_ascii_case(bytes, marker, search) {
            let drive_ok = pos >= 3
                && bytes[pos - 3].is_ascii_alphabetic()
                && bytes[pos - 2] == b':'
                && (bytes[pos - 1] == b'\\' || bytes[pos - 1] == b'/');
            if drive_ok {
                let start = pos - 3;
                let mut end = pos + marker.len();
                while end < bytes.len() && !is_path_end_byte(bytes[end]) {
                    end += 1;
                }
                if end > pos + marker.len() {
                    ranges.push((start, end));
                }
                search = end.max(pos + 1);
            } else {
                search = pos + 1;
            }
        }
    }
    apply_ranges(input, ranges)
}

fn mask_emails(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'@' {
            index += 1;
            continue;
        }
        let mut start = index;
        while start > 0 && is_email_local_byte(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = index + 1;
        while end < bytes.len() && is_email_domain_byte(bytes[end]) {
            end += 1;
        }
        if start < index && end > index + 1 {
            let domain = &input[index + 1..end];
            let has_valid_tld = domain
                .rsplit_once('.')
                .map(|(_, tld)| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
                .unwrap_or(false);
            if has_valid_tld {
                ranges.push((start, end));
            }
        }
        index += 1;
    }
    apply_ranges(input, ranges)
}

fn mask_authorization_schemes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    for scheme in [b"bearer ".as_slice(), b"basic ".as_slice()] {
        let mut search = 0;
        while let Some(pos) = find_subslice_ignore_ascii_case(bytes, scheme, search) {
            let boundary_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
            if boundary_ok {
                let mut value_start = pos + scheme.len();
                while value_start < bytes.len() && bytes[value_start] == b' ' {
                    value_start += 1;
                }
                let mut value_end = value_start;
                while value_end < bytes.len() && !is_authority_end_byte(bytes[value_end]) {
                    value_end += 1;
                }
                let value = &input[value_start..value_end];
                let looks_like_token = value.len() >= 12
                    && value.bytes().all(is_token_body_byte)
                    && value.bytes().any(|b| b.is_ascii_digit());
                if looks_like_token {
                    ranges.push((value_start, value_end));
                }
                search = value_end.max(pos + 1);
            } else {
                search = pos + 1;
            }
        }
    }
    apply_ranges(input, ranges)
}

fn mask_key_values(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let keys = [
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "refresh_token",
        "authorization",
    ];
    let mut ranges = Vec::new();
    for key in keys {
        let mut search = 0;
        while let Some(pos) = find_subslice(lower_bytes, key.as_bytes(), search) {
            let boundary_before = pos == 0 || !is_key_boundary_byte(lower_bytes[pos - 1]);
            let after_key = pos + key.len();
            let boundary_after =
                after_key >= lower_bytes.len() || !is_key_boundary_byte(lower_bytes[after_key]);
            if boundary_before && boundary_after {
                let mut cursor = after_key;
                while cursor < lower_bytes.len() && lower_bytes[cursor] == b' ' {
                    cursor += 1;
                }
                if cursor < lower_bytes.len()
                    && (lower_bytes[cursor] == b'=' || lower_bytes[cursor] == b':')
                {
                    cursor += 1;
                    while cursor < lower_bytes.len() && lower_bytes[cursor] == b' ' {
                        cursor += 1;
                    }
                    if cursor < lower_bytes.len() {
                        let quote = lower_bytes[cursor];
                        if quote == b'"' || quote == b'\'' {
                            let value_start = cursor + 1;
                            let mut value_end = value_start;
                            while value_end < bytes.len() && bytes[value_end] != quote {
                                value_end += 1;
                            }
                            if value_end > value_start && value_end < bytes.len() {
                                ranges.push((value_start, value_end));
                                search = value_end + 1;
                                continue;
                            }
                        } else {
                            let value_start = cursor;
                            let mut value_end = value_start;
                            while value_end < bytes.len()
                                && !is_key_value_end_byte(bytes[value_end])
                            {
                                value_end += 1;
                            }
                            if value_end > value_start {
                                ranges.push((value_start, value_end));
                                search = value_end;
                                continue;
                            }
                        }
                    }
                }
            }
            search = pos + 1;
        }
    }
    apply_ranges(input, ranges)
}

fn mask_known_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    for (prefixes, min_len, allowed) in [
        (
            &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"][..],
            12usize,
            is_token_byte as fn(u8) -> bool,
        ),
        (&["github_pat_"][..], 20, is_token_byte),
        (
            &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"][..],
            10,
            is_token_byte,
        ),
        (&["sk_live_", "rk_live_"][..], 16, is_token_byte),
        (&["sk-"][..], 16, is_token_byte),
    ] {
        for prefix in prefixes {
            let mut search = 0;
            while let Some(pos) = find_subslice(bytes, prefix.as_bytes(), search) {
                let preceded_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
                let suffix_start = pos + prefix.len();
                let mut end = suffix_start;
                while end < bytes.len() && allowed(bytes[end]) {
                    end += 1;
                }
                if preceded_ok && end - suffix_start >= min_len {
                    ranges.push((pos, end));
                    search = end.max(pos + 1);
                } else {
                    search = pos + 1;
                }
            }
        }
    }
    for prefix in [b"AKIA".as_slice(), b"ASIA".as_slice()] {
        let mut search = 0;
        while let Some(pos) = find_subslice(bytes, prefix, search) {
            let preceded_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
            let mut end = pos + prefix.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            let followed_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if preceded_ok && end - (pos + prefix.len()) >= 16 && followed_ok {
                ranges.push((pos, end));
                search = end.max(pos + 1);
            } else {
                search = pos + 1;
            }
        }
    }
    let mut search = 0;
    while let Some(pos) = find_subslice(bytes, b"eyJ", search) {
        let preceded_ok = pos == 0 || !is_token_byte(bytes[pos - 1]);
        if preceded_ok {
            if let Some(end) = jwt_token_end(bytes, pos) {
                ranges.push((pos, end));
                search = end.max(pos + 1);
                continue;
            }
        }
        search = pos + 1;
    }
    apply_ranges(input, ranges)
}

fn jwt_token_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut cursor = start;
    for segment in 0..3 {
        let segment_start = cursor;
        while cursor < bytes.len() && is_token_byte(bytes[cursor]) {
            cursor += 1;
        }
        let segment_len = cursor - segment_start;
        let min_len = match segment {
            0 => 4,
            1 => 2,
            _ => 1,
        };
        if segment_len < min_len {
            return None;
        }
        if segment == 2 {
            return Some(cursor);
        }
        if bytes.get(cursor) != Some(&b'.') {
            return None;
        }
        cursor += 1;
    }
    None
}

fn mask_guard_detected_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let token = &input[start..index];
        let trimmed = token.trim_matches(|c: char| {
            matches!(
                c,
                '=' | ',' | ';' | ')' | ']' | '}' | '(' | '[' | '{' | '"' | '\'' | '<' | '>'
            )
        });
        if trimmed.len() < 16 || !looks_like_credential_token(trimmed) {
            continue;
        }
        if guard::detect_secret(trimmed).is_some() {
            let offset = token.find(trimmed).unwrap_or(0);
            ranges.push((start + offset, start + offset + trimmed.len()));
        }
    }
    apply_ranges(input, ranges)
}

fn looks_like_credential_token(token: &str) -> bool {
    let candidate = token
        .rsplit(['=', ':'])
        .next()
        .unwrap_or(token)
        .trim_matches(|c: char| {
            matches!(
                c,
                '=' | ',' | ';' | ')' | ']' | '}' | '(' | '[' | '{' | '"' | '\'' | '<' | '>'
            )
        });
    [
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk_live_",
        "rk_live_",
    ]
    .iter()
    .any(|prefix| candidate.starts_with(prefix))
}

fn apply_ranges(input: &str, mut ranges: Vec<(usize, usize)>) -> String {
    if ranges.is_empty() {
        return input.to_string();
    }
    ranges.sort_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in ranges {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    for (start, end) in merged {
        out.push_str(&input[cursor..start]);
        out.push_str(REDACTED);
        cursor = end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || haystack.len() - from < needle.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

fn find_subslice_ignore_ascii_case(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || haystack.len() - from < needle.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
        .map(|offset| from + offset)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'-' || byte == b'.'
}

fn is_authority_end_byte(byte: u8) -> bool {
    matches!(
        byte,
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

fn is_path_end_byte(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'"'
            | b'\''
            | b'<'
            | b'>'
            | b'|'
            | b','
            | b';'
            | b')'
            | b']'
            | b'}'
            | b':'
    )
}

fn is_email_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

fn is_key_boundary_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_key_value_end_byte(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(byte, b',' | b';' | b'}' | b')' | b']' | b'&' | b'"' | b'\'')
}

fn is_token_body_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~' | b'+' | b'/' | b'=')
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_auto_pauses_after_timeout() {
        let mut watchdog = TaskWatchdog::with_last_heartbeat(1_000, 60);
        assert_eq!(watchdog.state(), WatchdogState::Active);
        assert_eq!(watchdog.check(1_059), WatchdogState::Active);
        assert_eq!(watchdog.check(1_060), WatchdogState::AutoPaused);
        assert!(watchdog.is_auto_paused());
        assert_eq!(watchdog.check(1_200), WatchdogState::AutoPaused);
    }

    #[test]
    fn watchdog_heartbeat_resets_timer_and_resumes() {
        let mut watchdog = TaskWatchdog::with_last_heartbeat(1_000, 60);
        assert_eq!(watchdog.check(1_100), WatchdogState::AutoPaused);
        watchdog.heartbeat(1_100);
        assert_eq!(watchdog.state(), WatchdogState::Active);
        assert_eq!(watchdog.last_heartbeat_secs(), 1_100);
        assert_eq!(watchdog.check(1_159), WatchdogState::Active);
        assert_eq!(watchdog.check(1_160), WatchdogState::AutoPaused);
    }

    #[test]
    fn watchdog_handles_clock_going_backwards_and_minimum_timeout() {
        let mut watchdog = TaskWatchdog::with_last_heartbeat(1_000, 0);
        assert_eq!(watchdog.timeout_secs(), 1);
        assert_eq!(watchdog.check(999), WatchdogState::Active);
        assert_eq!(watchdog.check(1_001), WatchdogState::AutoPaused);
        assert_eq!(TaskWatchdog::default().timeout_secs(), DEFAULT_TIMEOUT_SECS);
    }

    #[test]
    fn recovery_choice_transitions_from_auto_paused() {
        assert_eq!(
            RecoveryChoice::Retry.apply_to(RecoveryState::AutoPaused),
            Ok(RecoveryState::Resumed)
        );
        assert_eq!(
            RecoveryChoice::ChangeInstruction.apply_to(RecoveryState::AutoPaused),
            Ok(RecoveryState::AwaitingInstruction)
        );
        assert_eq!(
            RecoveryChoice::RestoreAndExit.apply_to(RecoveryState::AutoPaused),
            Ok(RecoveryState::RestoredAndExited)
        );
    }

    #[test]
    fn recovery_choice_rejects_when_not_auto_paused() {
        let result = RecoveryChoice::Retry.apply_to(RecoveryState::Active);
        assert!(matches!(
            result,
            Err(RecoveryError::NotAutoPaused {
                current: RecoveryState::Active
            })
        ));
        let mut handler = RecoveryHandler::new();
        assert!(handler.apply(RecoveryChoice::Retry).is_err());
        assert_eq!(handler.state(), RecoveryState::Active);
    }

    #[test]
    fn recovery_handler_applies_each_choice() {
        for (choice, expected) in [
            (RecoveryChoice::Retry, RecoveryState::Resumed),
            (
                RecoveryChoice::ChangeInstruction,
                RecoveryState::AwaitingInstruction,
            ),
            (
                RecoveryChoice::RestoreAndExit,
                RecoveryState::RestoredAndExited,
            ),
        ] {
            let mut handler = RecoveryHandler::new();
            handler.mark_auto_paused();
            assert_eq!(handler.apply(choice), Ok(expected));
            assert_eq!(handler.state(), expected);
        }
        assert_eq!(RecoveryChoice::Retry.label(), "やり直す");
        assert_eq!(RecoveryChoice::ChangeInstruction.label(), "指示を変える");
        assert_eq!(RecoveryChoice::RestoreAndExit.label(), "元に戻して終了");
        assert!(RecoveryChoice::RestoreAndExit.requires_restore());
        assert!(RecoveryChoice::ChangeInstruction.requires_new_instruction());
        assert!(RecoveryState::RestoredAndExited.is_terminal());
    }

    #[test]
    fn redact_masks_known_tokens_and_secrets() {
        let log = concat!(
            "aws=AKIAIOSFODNN7EXAMPLE\n",
            "github=ghp_1234567890abcdef\n",
            "pat=github_pat_11ABCDEFG0123456789_abcdefghij\n",
            "slack=xoxb-1234567890-abcdefghij\n",
            "stripe=sk_live_1234567890abcdef\n", // betterleaks:allow
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n", // betterleaks:allow
            "password=hunter2\n",
            "Authorization: Bearer abc123def456ghi789\n",
            "https://user:pass@example.invalid/path\n",
            "draft at /home/alice/project/secret.txt\n",
        );
        let redacted = redact_diagnostic_log(log);
        for raw in [
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_1234567890abcdef",
            "github_pat_11ABCDEFG",
            "xoxb-1234567890",
            "sk_live_1234567890abcdef", // betterleaks:allow
            "eyJhbGciOiJIUzI1NiJ9",
            "hunter2",
            "abc123def456ghi789",
            "user:pass",
            "alice",
        ] {
            assert!(!redacted.contains(raw), "raw secret leaked: {raw}");
        }
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn redact_masks_pem_private_keys() {
        let log = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\nafter";
        let redacted = redact_diagnostic_log(log);
        assert!(!redacted.contains("MIIBOgIBAAJBAK"));
        assert!(!redacted.contains("BEGIN RSA PRIVATE KEY"));
        assert!(redacted.contains("before"));
        assert!(redacted.contains("after"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn redact_masks_emails_and_unix_windows_home_paths() {
        let log = concat!(
            "contact alice@example.com for details\n",
            "unix /home/alice/.ssh/id_rsa and /Users/bob/Library/log.txt\n",
            "windows C:\\Users\\carol\\AppData\\secret.txt\n",
            "tilde ~/.config/app/token.txt\n",
        );
        let redacted = redact_diagnostic_log(log);
        for raw in [
            "alice@example.com",
            "/home/alice",
            "/Users/bob",
            "C:\\Users\\carol",
            "~/.config",
        ] {
            assert!(!redacted.contains(raw), "path leaked: {raw}");
        }
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn mask_basic_auth_urls_handles_long_prefix_and_multiple_urls() {
        let log = "012345678901234567890123456789 https://a.com https://u:p@b.com";
        let redacted = redact_diagnostic_log(log);
        assert!(!redacted.contains("u:p"), "redacted={redacted}");
        assert!(
            redacted.contains("https://[REDACTED]@b.com"),
            "redacted={redacted}"
        );
        assert!(redacted.contains("https://a.com"), "redacted={redacted}");
    }

    #[test]
    fn mask_basic_auth_urls_does_not_leak_user_after_plain_url() {
        let log = "https://example.com/aaaaaaaaaa https://user:pass@example.invalid";
        let redacted = redact_diagnostic_log(log);
        assert!(!redacted.contains("user"), "redacted={redacted}");
        assert!(!redacted.contains("pass"), "redacted={redacted}");
        assert!(
            redacted.contains("https://[REDACTED]@example.invalid"),
            "redacted={redacted}"
        );
        assert!(redacted.contains("https://example.com/aaaaaaaaaa"));
    }

    #[test]
    fn redact_keeps_everyday_text_intact() {
        let log = "task-force updated 3 files in drafts/note.txt without errors";
        let redacted = redact_diagnostic_log(log);
        assert_eq!(redacted, log);
        let prose = "basic authentication is enabled and secret key value goes here";
        assert_eq!(redact_diagnostic_log(prose), prose);
    }
}
