//! 監査イベントの JSONL 追記・読取・世代ローテーション。

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::escape_hatch;

/// `DEFAULT_MAX_BYTES` 定数。
pub const DEFAULT_MAX_BYTES: u64 = 1024 * 1024;
/// `DEFAULT_MAX_GENERATIONS` 定数。
pub const DEFAULT_MAX_GENERATIONS: usize = 3;
/// `AUDIT_DIR_NAME` 定数。
pub const AUDIT_DIR_NAME: &str = ".hako-audit";
/// `AUDIT_FILE_NAME` 定数。
pub const AUDIT_FILE_NAME: &str = "audit.jsonl";

#[derive(Debug, Clone, PartialEq, Eq)]
/// `AuditEvent` 構造体。
pub struct AuditEvent {
    pub ts_unix: u64,
    pub event_kind: String,
    pub action: String,
    pub decision: String,
    pub reason: String,
    pub detail: String,
}

impl AuditEvent {
    /// `new` を処理する。
    pub fn new(
        event_kind: impl Into<String>,
        action: impl Into<String>,
        decision: impl Into<String>,
        reason: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            ts_unix: current_unix_secs(),
            event_kind: event_kind.into(),
            action: action.into(),
            decision: decision.into(),
            reason: reason.into(),
            detail: detail.into(),
        }
    }

    /// `with_timestamp` を処理する。
    pub fn with_timestamp(mut self, ts_unix: u64) -> Self {
        self.ts_unix = ts_unix;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
/// `AuditRead` 構造体。
pub struct AuditRead {
    pub events: Vec<AuditEvent>,
    pub skipped_lines: usize,
    pub valid_lines: usize,
}

#[derive(Debug, Clone)]
/// `AuditLog` 構造体。
pub struct AuditLog {
    workspace_root: PathBuf,
    path: PathBuf,
    max_bytes: u64,
    max_generations: usize,
}

impl AuditLog {
    /// `new` を処理する。
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self::with_path(
            workspace_root,
            format!("{}/{}", AUDIT_DIR_NAME, AUDIT_FILE_NAME),
        )
    }

    /// `default_for_workspace` を処理する。
    pub fn default_for_workspace(workspace_root: impl Into<PathBuf>) -> Self {
        Self::new(workspace_root)
    }

    /// `with_path` を処理する。
    pub fn with_path(workspace_root: impl Into<PathBuf>, path: impl Into<PathBuf>) -> Self {
        let workspace_root = workspace_root.into();
        let raw_path = path.into();
        let path = if raw_path.is_relative() {
            workspace_root.join(&raw_path)
        } else {
            raw_path
        };
        Self {
            workspace_root,
            path,
            max_bytes: DEFAULT_MAX_BYTES,
            max_generations: DEFAULT_MAX_GENERATIONS,
        }
    }

    /// `with_limits` を処理する。
    pub fn with_limits(mut self, max_bytes: u64, max_generations: usize) -> Self {
        self.max_bytes = max_bytes.max(1);
        self.max_generations = max_generations;
        self
    }

    /// `with_rotation_limits` を処理する。
    pub fn with_rotation_limits(self, max_bytes: u64, max_generations: usize) -> Self {
        self.with_limits(max_bytes, max_generations)
    }

    /// `set_max_bytes` を処理する。
    pub fn set_max_bytes(&mut self, max_bytes: u64) {
        self.max_bytes = max_bytes.max(1);
    }

    /// `set_max_generations` を処理する。
    pub fn set_max_generations(&mut self, max_generations: usize) {
        self.max_generations = max_generations;
    }

    /// `path` を処理する。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `log_path` を処理する。
    pub fn log_path(&self) -> &Path {
        &self.path
    }

    /// `workspace_root` を処理する。
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// `max_bytes` を処理する。
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// `max_generations` を処理する。
    pub fn max_generations(&self) -> usize {
        self.max_generations
    }

    /// `append` を処理する。
    pub fn append(&self, event: &AuditEvent) -> io::Result<()> {
        let resolved = self.validate_log_location()?;
        if let Some(parent) = resolved.parent() {
            fs::create_dir_all(parent)?;
        }
        let resolved = self.validate_log_location()?;
        let sanitized = sanitize_event(event);
        let line = encode_event_line(&sanitized);
        if line.bytes().any(|byte| byte == b'\n' || byte == b'\r') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "監査イベントを 1 行に変換できませんでした",
            ));
        }
        rotate_if_needed(
            &resolved,
            line.len().saturating_add(1),
            self.max_bytes,
            self.max_generations,
        )?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&resolved)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        Ok(())
    }

    /// `record` を処理する。
    pub fn record(
        &self,
        event_kind: &str,
        action: &str,
        decision: &str,
        reason: &str,
        detail: &str,
    ) -> io::Result<()> {
        self.append(&AuditEvent::new(
            event_kind, action, decision, reason, detail,
        ))
    }

    /// `append_event` を処理する。
    pub fn append_event(&self, event: &AuditEvent) -> io::Result<()> {
        self.append(event)
    }

    /// `write_event` を処理する。
    pub fn write_event(&self, event: &AuditEvent) -> io::Result<()> {
        self.append(event)
    }

    /// `record_event` を処理する。
    pub fn record_event(&self, event: &AuditEvent) -> io::Result<()> {
        self.append(event)
    }

    /// `read_recent_events` を処理する。
    pub fn read_recent_events(&self, limit: usize) -> io::Result<Vec<AuditEvent>> {
        self.read_recent_events_with_stats(limit)
            .map(|read| read.events)
    }

    /// `read_recent_events_with_stats` を処理する。
    pub fn read_recent_events_with_stats(&self, limit: usize) -> io::Result<AuditRead> {
        read_recent_events_with_rotations(&self.path, self.max_generations, limit)
    }

    fn validate_log_location(&self) -> io::Result<PathBuf> {
        let current_dir = std::env::current_dir()?;
        let workspace_abs = if self.workspace_root.is_absolute() {
            normalize_lexical(&self.workspace_root)
        } else {
            normalize_lexical(&current_dir.join(&self.workspace_root))
        };
        let log_abs = if self.path.is_absolute() {
            normalize_lexical(&self.path)
        } else {
            normalize_lexical(&current_dir.join(&self.path))
        };
        let canonical_root = canonicalize_allow_missing(&workspace_abs).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "監査ログの作業フォルダを確認できません",
            )
        })?;

        let relative = if let Ok(relative) = log_abs.strip_prefix(&workspace_abs) {
            relative.to_path_buf()
        } else if let Ok(relative) = log_abs.strip_prefix(&canonical_root) {
            relative.to_path_buf()
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "監査ログは作業フォルダの外に保存できません",
            ));
        };
        if relative.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "監査ログのファイル名がありません",
            ));
        }

        let mut resolved = canonical_root.clone();
        for component in relative.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) => {
                    let next = resolved.join(name);
                    match fs::symlink_metadata(&next) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "監査ログの保存先にシンボリックリンクは使えません",
                                ));
                            }
                            if meta.is_dir() {
                                resolved = fs::canonicalize(&next).map_err(|err| {
                                    io::Error::new(err.kind(), "監査ログの保存先を確認できません")
                                })?;
                            } else {
                                resolved = next;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            resolved = next;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "監査ログの保存先が不正です",
                    ));
                }
            }
        }
        if !resolved.starts_with(&canonical_root) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "監査ログは作業フォルダの外に保存できません",
            ));
        }
        Ok(resolved)
    }
}

/// `append_event` を処理する。
pub fn append_event(log: &AuditLog, event: &AuditEvent) -> io::Result<()> {
    log.append(event)
}

/// `read_recent_events` を処理する。
pub fn read_recent_events(path: &Path, limit: usize) -> io::Result<Vec<AuditEvent>> {
    read_recent_events_with_stats(path, limit).map(|read| read.events)
}

/// `read_recent_events_with_stats` を処理する。
pub fn read_recent_events_with_stats(path: &Path, limit: usize) -> io::Result<AuditRead> {
    let (mut events, skipped_lines, valid_lines) = read_single_file(path)?;
    if events.len() > limit {
        events = events.split_off(events.len() - limit);
    }
    Ok(AuditRead {
        events,
        skipped_lines,
        valid_lines,
    })
}

/// `read_recent_events_with_rotations` を処理する。
pub fn read_recent_events_with_rotations(
    path: &Path,
    max_generations: usize,
    limit: usize,
) -> io::Result<AuditRead> {
    let mut events = Vec::new();
    let mut skipped_lines = 0usize;
    let mut valid_lines = 0usize;
    if max_generations > 0 {
        for generation in (1..=max_generations).rev() {
            let Some(generation_path) = rotation_path(path, generation) else {
                continue;
            };
            let (mut older, skipped, valid) = read_single_file(&generation_path)?;
            events.append(&mut older);
            skipped_lines += skipped;
            valid_lines += valid;
        }
    }
    let (mut current, skipped, valid) = read_single_file(path)?;
    events.append(&mut current);
    skipped_lines += skipped;
    valid_lines += valid;
    if events.len() > limit {
        events = events.split_off(events.len() - limit);
    }
    Ok(AuditRead {
        events,
        skipped_lines,
        valid_lines,
    })
}

fn read_single_file(path: &Path) -> io::Result<(Vec<AuditEvent>, usize, usize)> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0, 0)),
        Err(err) => return Err(err),
    };
    let mut events = Vec::new();
    let mut skipped_lines = 0usize;
    for raw_line in bytes.split(|&byte| byte == b'\n') {
        let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            skipped_lines += 1;
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        match parse_event_line(line) {
            Some(event) => events.push(event),
            None => skipped_lines += 1,
        }
    }
    let valid_lines = events.len();
    Ok((events, skipped_lines, valid_lines))
}

fn sanitize_event(event: &AuditEvent) -> AuditEvent {
    AuditEvent {
        ts_unix: event.ts_unix,
        event_kind: escape_hatch::redact_diagnostic_log(&event.event_kind),
        action: escape_hatch::redact_diagnostic_log(&event.action),
        decision: escape_hatch::redact_diagnostic_log(&event.decision),
        reason: escape_hatch::redact_diagnostic_log(&event.reason),
        detail: escape_hatch::redact_diagnostic_log(&event.detail),
    }
}

fn encode_event_line(event: &AuditEvent) -> String {
    format!(
        r#"{{"ts_unix":{},"event_kind":{},"action":{},"decision":{},"reason":{},"detail":{}}}"#,
        event.ts_unix,
        json_string(&event.event_kind),
        json_string(&event.action),
        json_string(&event.decision),
        json_string(&event.reason),
        json_string(&event.detail)
    )
}

fn rotate_if_needed(
    path: &Path,
    incoming_len: usize,
    max_bytes: u64,
    max_generations: usize,
) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログにシンボリックリンクは使えません",
        ));
    }
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログの保存先が通常のファイルではありません",
        ));
    }
    let existing = metadata.len();
    if existing == 0 || existing.saturating_add(incoming_len as u64) <= max_bytes {
        return Ok(());
    }
    rotate_files(path, max_generations)
}

fn rotate_files(path: &Path, max_generations: usize) -> io::Result<()> {
    if max_generations == 0 {
        return remove_if_exists(path);
    }
    let oldest = rotation_path(path, max_generations).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログのローテーション先を作れません",
        )
    })?;
    remove_if_exists(&oldest)?;
    for generation in (1..max_generations).rev() {
        let from = rotation_path(path, generation).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "監査ログのローテーション先を作れません",
            )
        })?;
        let to = rotation_path(path, generation + 1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "監査ログのローテーション先を作れません",
            )
        })?;
        match fs::rename(&from, &to) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    let first = rotation_path(path, 1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログのローテーション先を作れません",
        )
    })?;
    fs::rename(path, first)
}

fn rotation_path(path: &Path, generation: usize) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let mut rotated = OsString::from(file_name);
    rotated.push(format!(".{}", generation));
    Some(path.with_file_name(rotated))
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                }
            } else {
                fs::remove_dir_all(path)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_allow_missing(path: &Path) -> Option<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(&existing) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let resolved = fs::canonicalize(&existing).ok()?;
                    let mut base = resolved;
                    for name in tail.iter().rev() {
                        base.push(name);
                    }
                    return Some(base);
                }
                let mut resolved = fs::canonicalize(&existing).ok()?;
                for name in tail.iter().rev() {
                    resolved.push(name);
                }
                return Some(resolved);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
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

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_event_line(line: &str) -> Option<AuditEvent> {
    let mut parser = EventParser {
        bytes: line.as_bytes(),
        pos: 0,
    };
    parser.parse_event()
}

struct EventParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl EventParser<'_> {
    fn parse_event(&mut self) -> Option<AuditEvent> {
        self.skip_whitespace();
        if self.peek() != Some(b'{') {
            return None;
        }
        self.pos += 1;
        let mut ts_unix = None;
        let mut event_kind = None;
        let mut action = None;
        let mut decision = None;
        let mut reason = None;
        let mut detail = None;
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            return None;
        }
        loop {
            self.skip_whitespace();
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            self.skip_whitespace();
            match key.as_str() {
                "ts_unix" => {
                    if ts_unix.is_some() {
                        return None;
                    }
                    ts_unix = Some(self.parse_u64()?);
                }
                "event_kind" => {
                    if event_kind.is_some() {
                        return None;
                    }
                    event_kind = Some(self.parse_string()?);
                }
                "action" => {
                    if action.is_some() {
                        return None;
                    }
                    action = Some(self.parse_string()?);
                }
                "decision" => {
                    if decision.is_some() {
                        return None;
                    }
                    decision = Some(self.parse_string()?);
                }
                "reason" => {
                    if reason.is_some() {
                        return None;
                    }
                    reason = Some(self.parse_string()?);
                }
                "detail" => {
                    if detail.is_some() {
                        return None;
                    }
                    detail = Some(self.parse_string()?);
                }
                _ => return None,
            }
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.skip_whitespace();
        if self.pos != self.bytes.len() {
            return None;
        }
        Some(AuditEvent {
            ts_unix: ts_unix?,
            event_kind: event_kind?,
            action: action?,
            decision: decision?,
            reason: reason?,
            detail: detail?,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_u64(&mut self) -> Option<u64> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        text.parse::<u64>().ok()
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek()?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = self.peek()?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if self.peek() != Some(b'\\') {
                                    return None;
                                }
                                self.pos += 1;
                                if self.peek() != Some(b'u') {
                                    return None;
                                }
                                self.pos += 1;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                char::from_u32(combined)?
                            } else {
                                char::from_u32(code)?
                            };
                            out.push(ch);
                        }
                        _ => return None,
                    }
                }
                byte if byte < 0x20 => return None,
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Option<u32> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let text = std::str::from_utf8(slice).ok()?;
        let code = u32::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(code)
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 監査ログ検索条件。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// イベント種別フィルタ（大文字小文字無視の部分一致）。
    pub kind: Option<String>,
    /// 結果/decision フィルタ（大文字小文字無視の部分一致）。
    pub decision: Option<String>,
    /// 任意フィールド横断のキーワード（大文字小文字無視の部分一致）。
    pub keyword: Option<String>,
    /// 返す最大件数（0 は 0 件）。
    pub limit: usize,
}

impl AuditQuery {
    /// 条件に一致するかを判定する。
    pub fn matches(&self, event: &AuditEvent) -> bool {
        if let Some(kind) = &self.kind {
            if !contains_ignore_ascii_case(&event.event_kind, kind) {
                return false;
            }
        }
        if let Some(decision) = &self.decision {
            if !contains_ignore_ascii_case(&event.decision, decision) {
                return false;
            }
        }
        if let Some(keyword) = &self.keyword {
            let hay = [
                event.event_kind.as_str(),
                event.action.as_str(),
                event.decision.as_str(),
                event.reason.as_str(),
                event.detail.as_str(),
            ];
            if !hay.iter().any(|v| contains_ignore_ascii_case(v, keyword)) {
                return false;
            }
        }
        true
    }
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    for i in 0..=h.len() - n.len() {
        if h[i..i + n.len()]
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return true;
        }
    }
    false
}

/// 現行ログ（必要ならローテーション分も含む）を読み、条件で絞り込む。
pub fn query_events_with_rotations(
    path: &Path,
    max_generations: usize,
    query: &AuditQuery,
) -> io::Result<AuditRead> {
    let mut events = Vec::new();
    let mut skipped_lines = 0usize;
    let mut valid_lines = 0usize;
    if max_generations > 0 {
        for generation in (1..=max_generations).rev() {
            let Some(generation_path) = rotation_path(path, generation) else {
                continue;
            };
            let (older, skipped, valid) = read_single_file(&generation_path)?;
            for ev in older {
                if query.matches(&ev) {
                    events.push(ev);
                }
            }
            skipped_lines += skipped;
            valid_lines += valid;
        }
    }
    let (current, skipped, valid) = read_single_file(path)?;
    for ev in current {
        if query.matches(&ev) {
            events.push(ev);
        }
    }
    skipped_lines += skipped;
    valid_lines += valid;
    if events.len() > query.limit {
        events = events.split_off(events.len() - query.limit);
    }
    Ok(AuditRead {
        events,
        skipped_lines,
        valid_lines,
    })
}

/// 監査イベント一覧を JSON 配列としてエクスポートする（再リダクション適用）。
pub fn export_json(events: &[AuditEvent]) -> String {
    let mut out = String::from("[\n");
    for (i, event) in events.iter().enumerate() {
        let sanitized = sanitize_event(event);
        let line = encode_event_line(&sanitized);
        out.push_str("  ");
        out.push_str(&line);
        if i + 1 < events.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out.push('\n');
    out
}

fn csv_escape(value: &str) -> String {
    // Re-apply redaction before export.
    let redacted = escape_hatch::redact_diagnostic_log(value);
    let mut safe = redacted;
    if let Some(first) = safe.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
            safe.insert(0, '\'');
        }
    }
    let needs_quote =
        safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r');
    if needs_quote {
        let mut out = String::from("\"");
        for ch in safe.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
        out
    } else {
        safe
    }
}

/// 監査イベント一覧を CSV としてエクスポートする（再リダクション + 数式インジェクション対策）。
pub fn export_csv(events: &[AuditEvent]) -> String {
    let mut out = String::from("ts_unix,event_kind,action,decision,reason,detail\n");
    for event in events {
        let sanitized = sanitize_event(event);
        let row = [
            sanitized.ts_unix.to_string(),
            csv_escape(&sanitized.event_kind),
            csv_escape(&sanitized.action),
            csv_escape(&sanitized.decision),
            csv_escape(&sanitized.reason),
            csv_escape(&sanitized.detail),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct AuditTestLayout {
        base: PathBuf,
    }

    impl AuditTestLayout {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "hako-guard-audit-test-{}-{}",
                std::process::id(),
                id
            ));
            fs::create_dir_all(&base).expect("create temp base");
            Self { base }
        }

        fn workspace(&self) -> PathBuf {
            let ws = self.base.join("ws");
            fs::create_dir_all(&ws).expect("create workspace");
            ws
        }
    }

    impl Drop for AuditTestLayout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn append_redacts_secrets_and_keeps_single_jsonl_line() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        let event = AuditEvent::new(
            "guard_decision",
            "write_file token=ghp_1234567890abcdef /home/alice/secret.txt",
            "deny",
            "password=hunter2 https://user:pass@example.invalid/path alice@example.com",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\nline2\u{0007}",
        )
        .with_timestamp(1_700_000_000);
        log.append(&event).unwrap();

        let raw = fs::read_to_string(log.path()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 1, "raw={raw}");
        for leaked in [
            "ghp_1234567890abcdef",
            "/home/alice",
            "hunter2",
            "user:pass",
            "alice@example.com",
            "BEGIN RSA PRIVATE KEY",
            "MIIBOgIBAAJBAK",
        ] {
            assert!(!raw.contains(leaked), "leaked {leaked} in {raw}");
        }
        assert!(raw.contains("[REDACTED]"));
        assert!(raw.contains("\\n"));
        assert!(raw.contains("\\u0007"));
        assert!(!raw.contains('\u{0007}'));

        let events = log.read_recent_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ts_unix, 1_700_000_000);
        assert_eq!(events[0].event_kind, "guard_decision");
        assert!(events[0].action.contains("[REDACTED]"));
        assert!(events[0].reason.contains("[REDACTED]"));
        assert!(events[0].detail.contains("[REDACTED]"));
        assert!(events[0].detail.contains("line2"));
        assert!(events[0].detail.contains('\u{0007}'));
    }

    #[test]
    fn append_escapes_quotes_backslashes_and_control_chars() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        let event = AuditEvent::new(
            "inspect",
            "quote=\" and slash=\\",
            "approved",
            "tab=\t, cr=\r, nl=\n",
            "control=\u{0001}\u{001f}",
        )
        .with_timestamp(42);
        log.append(&event).unwrap();

        let raw = fs::read_to_string(log.path()).unwrap();
        assert_eq!(raw.lines().count(), 1);
        let events = read_recent_events(log.path(), 5).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "quote=\" and slash=\\");
        assert_eq!(events[0].reason, "tab=\t, cr=\r, nl=\n");
        assert_eq!(events[0].detail, "control=\u{0001}\u{001f}");
    }

    #[test]
    fn rotates_at_size_limit_and_keeps_configured_generations() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws).with_limits(360, 2);
        for index in 0..12 {
            let event = AuditEvent::new(
                "snapshot",
                format!("action-{index}"),
                "allow",
                "reason",
                "detail",
            )
            .with_timestamp(index as u64);
            log.append(&event).unwrap();
        }

        let base = log.path();
        let gen1 = rotation_path(base, 1).unwrap();
        let gen2 = rotation_path(base, 2).unwrap();
        let gen3 = rotation_path(base, 3).unwrap();
        assert!(base.exists());
        assert!(gen1.exists());
        assert!(gen2.exists());
        assert!(!gen3.exists());
        for path in [base, gen1.as_path(), gen2.as_path()] {
            let size = fs::metadata(path).unwrap().len();
            assert!(size <= 360, "path={path:?} size={size}");
        }

        let all = read_recent_events_with_rotations(base, 2, 1000).unwrap();
        assert!(
            (6..=10).contains(&all.events.len()),
            "retained={}",
            all.events.len()
        );
        assert_eq!(all.events.last().unwrap().action, "action-11");
        assert_ne!(all.events.first().unwrap().action, "action-0");

        let recent = log.read_recent_events(3).unwrap();
        let actions: Vec<&str> = recent.iter().map(|event| event.action.as_str()).collect();
        assert_eq!(actions, vec!["action-9", "action-10", "action-11"]);
    }

    #[test]
    fn rotation_with_zero_generations_discards_old_file() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws).with_limits(120, 0);
        for index in 0..6 {
            log.record("estop", &format!("action-{index}"), "deny", "", "")
                .unwrap();
        }
        assert!(!rotation_path(log.path(), 1).unwrap().exists());
        let events = log.read_recent_events(100).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "action-5");
    }

    #[test]
    fn rejects_symlinked_audit_directory_or_file_outside_workspace() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let layout = AuditTestLayout::new();
            let ws = layout.workspace();
            let outside = layout.base.join("outside");
            fs::create_dir_all(&outside).unwrap();
            symlink(&outside, ws.join(AUDIT_DIR_NAME)).unwrap();
            let log = AuditLog::new(&ws);
            let err = log
                .record("guard_decision", "write_file", "deny", "secret", "detail")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(!outside.join(AUDIT_FILE_NAME).exists());

            let layout2 = AuditTestLayout::new();
            let ws2 = layout2.workspace();
            fs::create_dir_all(ws2.join(AUDIT_DIR_NAME)).unwrap();
            let outside_file = layout2.base.join("outside-audit.jsonl");
            fs::write(&outside_file, "outside-content\n").unwrap();
            symlink(
                &outside_file,
                ws2.join(AUDIT_DIR_NAME).join(AUDIT_FILE_NAME),
            )
            .unwrap();
            let log2 = AuditLog::new(&ws2);
            let err = log2
                .record("guard_decision", "write_file", "deny", "reason", "detail")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                fs::read_to_string(&outside_file).unwrap(),
                "outside-content\n"
            );
        }
    }

    #[test]
    fn rejects_audit_path_outside_workspace_and_parent_traversal() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let outside = layout.base.join("outside.jsonl");
        let log = AuditLog::with_path(&ws, &outside);
        let err = log
            .record("snapshot", "create", "allow", "", "")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!outside.exists());

        let traversal = AuditLog::with_path(&ws, PathBuf::from("../escape.jsonl"));
        let err = traversal
            .record("snapshot", "create", "allow", "", "")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn read_recent_events_skips_corrupt_lines_and_counts_them() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let path = ws.join("audit.jsonl");
        let valid1 = encode_event_line(
            &AuditEvent::new("snapshot", "a1", "allow", "", "").with_timestamp(1),
        );
        let valid2 =
            encode_event_line(&AuditEvent::new("restore", "a2", "allow", "", "").with_timestamp(2));
        let corrupt = [
            "not json".to_string(),
            "{".to_string(),
            r#"{"ts_unix":3,"event_kind":"estop","action":"a3"}"#.to_string(),
            r#"{"ts_unix":"bad","event_kind":"estop","action":"a3","decision":"","reason":"","detail":""}"#.to_string(),
            r#"{"ts_unix":4,"event_kind":"estop","action":"a4","decision":"","reason":"","detail":""} trailing"#.to_string(),
        ];
        let mut content = String::new();
        content.push_str(&valid1);
        content.push('\n');
        for line in &corrupt {
            content.push_str(line);
            content.push('\n');
        }
        content.push_str(&valid2);
        content.push('\n');
        content.push('\n');
        fs::write(&path, content).unwrap();

        let events = read_recent_events(&path, 10).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action, "a1");
        assert_eq!(events[1].action, "a2");

        let stats = read_recent_events_with_stats(&path, 10).unwrap();
        assert_eq!(stats.valid_lines, 2);
        assert_eq!(stats.skipped_lines, corrupt.len());
        assert_eq!(stats.events.len(), 2);
    }

    #[test]
    fn read_recent_events_respects_limit_and_missing_file() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let path = ws.join("audit.jsonl");
        let missing = read_recent_events(&path, 5).unwrap();
        assert!(missing.is_empty());

        let log = AuditLog::with_path(&ws, "audit.jsonl");
        for index in 0..5 {
            log.record("guard_decision", &format!("a{index}"), "allow", "", "")
                .unwrap();
        }
        let last_two = read_recent_events(&path, 2).unwrap();
        let actions: Vec<&str> = last_two.iter().map(|event| event.action.as_str()).collect();
        assert_eq!(actions, vec!["a3", "a4"]);
        assert!(read_recent_events(&path, 0).unwrap().is_empty());
    }

    #[test]
    fn event_roundtrip_handles_unicode_and_unknown_escape_cases() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        let event = AuditEvent::new("inspect", "操作メモ", "approved", "理由", "詳細 🚀")
            .with_timestamp(1234);
        log.append(&event).unwrap();
        let read = log.read_recent_events(1).unwrap();
        assert_eq!(read, vec![event]);

        let manual = "{\"ts_unix\":5,\"event_kind\":\"inspect\",\"action\":\"\\u3042\",\"decision\":\"approved\",\"reason\":\"\",\"detail\":\"\"}\n";
        fs::write(log.path(), manual).unwrap();
        let read = log.read_recent_events(1).unwrap();
        assert_eq!(read[0].action, "あ");
    }

    #[test]
    fn query_filters_by_kind_decision_keyword_and_limit() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        log.append(&AuditEvent::new("guard", "read", "allow", "ok", "safe"))
            .unwrap();
        log.append(&AuditEvent::new(
            "guard",
            "write",
            "deny",
            "blocked",
            "secret path",
        ))
        .unwrap();
        log.append(&AuditEvent::new(
            "runner", "run", "error", "timeout", "detail",
        ))
        .unwrap();

        let q = AuditQuery {
            kind: Some("GUARD".to_string()),
            decision: Some("deny".to_string()),
            keyword: Some("SECRET".to_string()),
            limit: 10,
        };
        let read = query_events_with_rotations(log.path(), DEFAULT_MAX_GENERATIONS, &q).unwrap();
        assert_eq!(read.events.len(), 1);
        assert_eq!(read.events[0].action, "write");
        assert_eq!(read.skipped_lines, 0);

        let q2 = AuditQuery {
            kind: None,
            decision: Some("allow".to_string()),
            keyword: None,
            limit: 1,
        };
        let read2 = query_events_with_rotations(log.path(), DEFAULT_MAX_GENERATIONS, &q2).unwrap();
        assert_eq!(read2.events.len(), 1);
        assert_eq!(read2.events[0].decision, "allow");
    }

    #[test]
    fn query_skips_corrupted_lines_and_reports_count() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        log.append(&AuditEvent::new("guard", "read", "allow", "ok", "a"))
            .unwrap();
        // inject corrupted and non-json lines
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(log.path())
                .unwrap();
            f.write_all(b"not-json\n{broken\n").unwrap();
        }
        log.append(&AuditEvent::new("guard", "read", "allow", "ok", "b"))
            .unwrap();

        let q = AuditQuery {
            kind: None,
            decision: None,
            keyword: None,
            limit: 10,
        };
        let read = query_events_with_rotations(log.path(), DEFAULT_MAX_GENERATIONS, &q).unwrap();
        assert_eq!(read.events.len(), 2);
        assert_eq!(read.skipped_lines, 2);
        assert_eq!(read.valid_lines, 2);
    }

    #[test]
    fn export_csv_escapes_formula_injection_and_redacts() {
        let events = vec![AuditEvent {
            ts_unix: 1,
            event_kind: "guard".to_string(),
            action: "=SUM(A1:A2)".to_string(),
            decision: "deny".to_string(),
            reason: "+cmd".to_string(),
            detail: "token=sk-proj-1234567890abcdef".to_string(),
        }];
        let csv = export_csv(&events);
        let mut lines = csv.lines();
        assert_eq!(
            lines.next().unwrap(),
            "ts_unix,event_kind,action,decision,reason,detail"
        );
        let row = lines.next().unwrap();
        assert!(row.contains("'=SUM(A1:A2)"));
        assert!(row.contains("'+cmd"));
        assert!(!row.contains("sk-proj-1234567890abcdef"));
        assert!(row.contains("[REDACTED]"));

        let json = export_json(&events);
        assert!(!json.contains("sk-proj-1234567890abcdef"));
        assert!(json.contains("[REDACTED]"));
    }
}
