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
    pub prev_hash: Option<String>,
    pub entry_hash: Option<String>,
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
            prev_hash: None,
            entry_hash: None,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyIssueKind {
    Tampered,
    ChainMismatch,
    CorruptJson,
}

impl VerifyIssueKind {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyIssueKind::Tampered => "tampered",
            VerifyIssueKind::ChainMismatch => "chain_mismatch",
            VerifyIssueKind::CorruptJson => "corrupt_json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyIssue {
    pub line: usize,
    pub kind: VerifyIssueKind,
    pub message: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked_lines: usize,
    pub hashed_lines: usize,
    pub legacy_lines: usize,
    pub issues: Vec<VerifyIssue>,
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
        let mut sanitized = sanitize_event(event);
        // Attach hash chain fields when missing (normal append path).
        if sanitized.prev_hash.is_none() || sanitized.entry_hash.is_none() {
            let prev = last_entry_hash_across_rotations(&resolved, self.max_generations)?;
            let prev = prev.unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
            let entry_hash = compute_entry_hash(&prev, &sanitized);
            sanitized.prev_hash = Some(prev);
            sanitized.entry_hash = Some(entry_hash);
        }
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

    pub fn verify(&self) -> io::Result<VerifyReport> {
        verify_log(&self.path, self.max_generations)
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

pub fn verify_log(path: &Path, max_generations: usize) -> io::Result<VerifyReport> {
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut line_no: usize = 0;

    let push_file =
        |p: &Path, lines: &mut Vec<(usize, String)>, line_no: &mut usize| -> io::Result<()> {
            let bytes = match fs::read(p) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err),
            };
            for raw_line in bytes.split(|&byte| byte == b'\n') {
                let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                if line_bytes.is_empty() {
                    // skip truly empty trailing split artifact only when it's the final empty segment? handled by trim check below
                }
                let Ok(line) = std::str::from_utf8(line_bytes) else {
                    *line_no += 1;
                    lines.push((*line_no, "\u{FFFD}".to_string()));
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                *line_no += 1;
                lines.push((*line_no, line.to_string()));
            }
            Ok(())
        };

    if max_generations > 0 {
        for generation in (1..=max_generations).rev() {
            if let Some(gp) = rotation_path(path, generation) {
                push_file(&gp, &mut lines, &mut line_no)?;
            }
        }
    }
    push_file(path, &mut lines, &mut line_no)?;

    let mut report = VerifyReport {
        ok: true,
        checked_lines: lines.len(),
        hashed_lines: 0,
        legacy_lines: 0,
        issues: Vec::new(),
    };
    let mut expected_prev = GENESIS_PREV_HASH.to_string();

    for (n, line) in &lines {
        match parse_event_line(line) {
            None => {
                report.ok = false;
                report.issues.push(VerifyIssue {
                    line: *n,
                    kind: VerifyIssueKind::CorruptJson,
                    message: "破損したJSON行です".to_string(),
                    expected: None,
                    actual: Some(truncate_for_report(line, 120)),
                });
            }
            Some(event) => {
                match (&event.prev_hash, &event.entry_hash) {
                    (Some(prev), Some(hash)) => {
                        let is_first_hashed = report.hashed_lines == 0;
                        report.hashed_lines += 1;
                        if prev != &expected_prev {
                            // If the first surviving hashed line doesn't start at genesis,
                            // older rotated generations were likely truncated by retention.
                            // Accept as an anchor but still verify the entry's own hash.
                            let truncated_head =
                                is_first_hashed && expected_prev == GENESIS_PREV_HASH;
                            if !truncated_head {
                                report.ok = false;
                                report.issues.push(VerifyIssue {
                                    line: *n,
                                    kind: VerifyIssueKind::ChainMismatch,
                                    message: "前のハッシュが一致しません（改ざん・行削除・順序入れ替えの可能性）".to_string(),
                                    expected: Some(expected_prev.clone()),
                                    actual: Some(prev.clone()),
                                });
                            }
                        }
                        let recomputed = compute_entry_hash(prev, &event);
                        if &recomputed != hash {
                            report.ok = false;
                            report.issues.push(VerifyIssue {
                                line: *n,
                                kind: VerifyIssueKind::Tampered,
                                message: "エントリのハッシュが一致しません（内容改ざんの可能性）"
                                    .to_string(),
                                expected: Some(recomputed),
                                actual: Some(hash.clone()),
                            });
                        }
                        // Advance by the stored hash so only the broken link is reported.
                        expected_prev = hash.clone();
                    }
                    _ => {
                        // Legacy line without hash fields: compatible, does not advance chain.
                        report.legacy_lines += 1;
                    }
                }
            }
        }
    }

    Ok(report)
}

fn truncate_for_report(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

fn read_single_file_raw_lines(path: &Path) -> io::Result<Vec<String>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut lines = Vec::new();
    for raw_line in bytes.split(|&byte| byte == b'\n') {
        let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            // Keep a marker for corrupted non-utf8 lines as a lossy placeholder; verify handles via parse failure.
            lines.push(String::from("\u{0000}"));
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        lines.push(line.to_string());
    }
    Ok(lines)
}

fn last_entry_hash_across_rotations(
    path: &Path,
    max_generations: usize,
) -> io::Result<Option<String>> {
    let mut last: Option<String> = None;
    if max_generations > 0 {
        for generation in (1..=max_generations).rev() {
            let Some(generation_path) = rotation_path(path, generation) else {
                continue;
            };
            for line in read_single_file_raw_lines(&generation_path)? {
                if let Some(event) = parse_event_line(&line) {
                    if let Some(hash) = event.entry_hash {
                        last = Some(hash);
                    }
                }
            }
        }
    }
    for line in read_single_file_raw_lines(path)? {
        if let Some(event) = parse_event_line(&line) {
            if let Some(hash) = event.entry_hash {
                last = Some(hash);
            }
        }
    }
    Ok(last)
}

fn sanitize_event(event: &AuditEvent) -> AuditEvent {
    AuditEvent {
        ts_unix: event.ts_unix,
        event_kind: escape_hatch::redact_diagnostic_log(&event.event_kind),
        action: escape_hatch::redact_diagnostic_log(&event.action),
        decision: escape_hatch::redact_diagnostic_log(&event.decision),
        reason: escape_hatch::redact_diagnostic_log(&event.reason),
        detail: escape_hatch::redact_diagnostic_log(&event.detail),
        prev_hash: event.prev_hash.clone(),
        entry_hash: event.entry_hash.clone(),
    }
}

fn encode_event_payload_v1(event: &AuditEvent) -> String {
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

fn compute_entry_hash(prev_hash: &str, event: &AuditEvent) -> String {
    let payload = encode_event_payload_v1(event);
    let mut material = String::with_capacity(prev_hash.len() + payload.len());
    material.push_str(prev_hash);
    material.push_str(&payload);
    sha256_hex(material.as_bytes())
}

fn encode_event_line(event: &AuditEvent) -> String {
    if let (Some(prev), Some(hash)) = (&event.prev_hash, &event.entry_hash) {
        format!(
            r#"{{"ts_unix":{},"event_kind":{},"action":{},"decision":{},"reason":{},"detail":{},"prev_hash":{},"entry_hash":{}}}"#,
            event.ts_unix,
            json_string(&event.event_kind),
            json_string(&event.action),
            json_string(&event.decision),
            json_string(&event.reason),
            json_string(&event.detail),
            json_string(prev),
            json_string(hash)
        )
    } else {
        encode_event_payload_v1(event)
    }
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
        let mut prev_hash = None;
        let mut entry_hash = None;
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
                "prev_hash" => {
                    if prev_hash.is_some() {
                        return None;
                    }
                    prev_hash = Some(self.parse_string()?);
                }
                "entry_hash" => {
                    if entry_hash.is_some() {
                        return None;
                    }
                    entry_hash = Some(self.parse_string()?);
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
            prev_hash,
            entry_hash,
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

pub const GENESIS_PREV_HASH: &str = "00000000000000000000000000000000\
00000000000000000000000000000000";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{:02x}", b);
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Pre-processing: padding
    let mut msg = data.to_vec();
    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    // Process each 512-bit chunk
    let mut offset = 0usize;
    while offset < msg.len() {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            let j = offset + i * 4;
            w[i] = ((msg[j] as u32) << 24)
                | ((msg[j + 1] as u32) << 16)
                | ((msg[j + 2] as u32) << 8)
                | (msg[j + 3] as u32);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        let mut t = 0usize;
        while t < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            t += 1;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);

        offset += 64;
    }

    let mut out = [0u8; 32];
    let mut idx = 0usize;
    while idx < 8 {
        let bytes = h[idx].to_be_bytes();
        let base = idx * 4;
        out[base] = bytes[0];
        out[base + 1] = bytes[1];
        out[base + 2] = bytes[2];
        out[base + 3] = bytes[3];
        idx += 1;
    }
    out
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// 監査ログ保持ポリシー。`None` の項目は評価しない。
pub struct AuditRetentionPolicy {
    /// 現在時刻から見て保持する最大秒数（超過した古いログが削除候補）。
    pub max_age_secs: Option<u64>,
    /// 保持する監査ログファイル数の上限（現行 + ローテーション世代）。
    pub max_files: Option<usize>,
    /// 監査ログ合計サイズの上限（バイト）。
    pub max_total_bytes: Option<u64>,
}

impl AuditRetentionPolicy {
    /// 何も削除しないポリシー。
    pub fn keep_all() -> Self {
        Self {
            max_age_secs: None,
            max_files: None,
            max_total_bytes: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.max_age_secs.is_none() && self.max_files.is_none() && self.max_total_bytes.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// 保持ポリシー評価で削除対象になったファイル。
pub struct RetentionCandidate {
    pub path: PathBuf,
    pub generation: u32,
    pub size_bytes: u64,
    pub latest_ts_unix: Option<u64>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// 保持ポリシー評価結果（dry-run プレビュー）。
pub struct RetentionPlan {
    pub scanned_files: usize,
    pub kept_files: usize,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub candidates: Vec<RetentionCandidate>,
    pub dry_run: bool,
}

impl RetentionPlan {
    pub fn is_noop(&self) -> bool {
        self.candidates.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// パージ実行結果。
pub struct RetentionApplyReport {
    pub plan: RetentionPlan,
    pub deleted_files: usize,
    pub deleted_bytes: u64,
}

#[derive(Debug, Clone)]
struct AuditFileEntry {
    path: PathBuf,
    generation: u32, // 0 = current
    size_bytes: u64,
    latest_ts_unix: Option<u64>,
}

impl AuditLog {
    /// 保持ポリシーを dry-run 評価する。ファイルは変更しない。
    pub fn plan_retention(
        &self,
        policy: &AuditRetentionPolicy,
        now_unix: u64,
    ) -> io::Result<RetentionPlan> {
        self.plan_retention_impl(policy, now_unix, true)
    }

    /// 保持ポリシーを評価し、対象ファイルを安全に削除する。
    pub fn apply_retention(
        &self,
        policy: &AuditRetentionPolicy,
        now_unix: u64,
    ) -> io::Result<RetentionApplyReport> {
        let plan = self.plan_retention_impl(policy, now_unix, false)?;
        let mut deleted_files = 0usize;
        let mut deleted_bytes = 0u64;
        for c in &plan.candidates {
            // 再検証してから削除（TOCTOU軽減・symlink拒否）
            ensure_deletable_audit_file(&self.workspace_root, &self.path, &c.path)?;
            match fs::remove_file(&c.path) {
                Ok(()) => {
                    deleted_files += 1;
                    deleted_bytes = deleted_bytes.saturating_add(c.size_bytes);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(RetentionApplyReport {
            plan,
            deleted_files,
            deleted_bytes,
        })
    }

    fn plan_retention_impl(
        &self,
        policy: &AuditRetentionPolicy,
        now_unix: u64,
        dry_run: bool,
    ) -> io::Result<RetentionPlan> {
        let _ = self.validate_log_location()?;
        let entries = collect_audit_files(&self.workspace_root, &self.path)?;
        let total_bytes = entries
            .iter()
            .fold(0u64, |a, e| a.saturating_add(e.size_bytes));
        let mut candidates: Vec<RetentionCandidate> = Vec::new();
        let mut marked: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();

        if !policy.is_empty() {
            // 日数超過（古いもの）。current(0)も対象になり得るが、明示ポリシー時のみ。
            if let Some(max_age) = policy.max_age_secs {
                for e in &entries {
                    if let Some(ts) = e.latest_ts_unix {
                        let age = now_unix.saturating_sub(ts);
                        if age > max_age {
                            mark_candidate(
                                &mut candidates,
                                &mut marked,
                                e,
                                "max_age_secs".to_string(),
                            );
                        }
                    } else {
                        // タイムスタンプ不明ファイルは保持日数判定不能。フェイルクローズで削除しない。
                    }
                }
            }

            // 世代/ファイル数上限: 新しい順に残し、超過する古い世代を削除。
            if let Some(max_files) = policy.max_files {
                let mut sorted = entries.clone();
                sorted.sort_by_key(|a| a.generation); // 0=current,1=newer rotated
                if sorted.len() > max_files {
                    for e in sorted.iter().skip(max_files) {
                        mark_candidate(&mut candidates, &mut marked, e, "max_files".to_string());
                    }
                }
            }

            // 合計サイズ上限: 古い世代から削減。
            if let Some(max_total) = policy.max_total_bytes {
                let mut remaining = total_bytes;
                if remaining > max_total {
                    let mut sorted = entries.clone();
                    sorted.sort_by_key(|b| std::cmp::Reverse(b.generation)); // oldest first
                    for e in &sorted {
                        if remaining <= max_total {
                            break;
                        }
                        if marked.contains(&e.generation) {
                            remaining = remaining.saturating_sub(e.size_bytes);
                            continue;
                        }
                        mark_candidate(
                            &mut candidates,
                            &mut marked,
                            e,
                            "max_total_bytes".to_string(),
                        );
                        remaining = remaining.saturating_sub(e.size_bytes);
                    }
                }
            }
        }

        // 決定論的順序
        candidates.sort_by(|a, b| b.generation.cmp(&a.generation).then(a.path.cmp(&b.path)));
        let reclaimable_bytes = candidates
            .iter()
            .fold(0u64, |a, c| a.saturating_add(c.size_bytes));
        let kept_files = entries.len().saturating_sub(candidates.len());
        Ok(RetentionPlan {
            scanned_files: entries.len(),
            kept_files,
            total_bytes,
            reclaimable_bytes,
            candidates,
            dry_run,
        })
    }
}

fn mark_candidate(
    out: &mut Vec<RetentionCandidate>,
    marked: &mut std::collections::BTreeSet<u32>,
    e: &AuditFileEntry,
    reason: String,
) {
    if marked.insert(e.generation) {
        out.push(RetentionCandidate {
            path: e.path.clone(),
            generation: e.generation,
            size_bytes: e.size_bytes,
            latest_ts_unix: e.latest_ts_unix,
            reasons: vec![reason],
        });
    } else if let Some(c) = out.iter_mut().find(|c| c.generation == e.generation) {
        if !c.reasons.iter().any(|r| r == &reason) {
            c.reasons.push(reason);
        }
    }
}

fn collect_audit_files(workspace_root: &Path, log_path: &Path) -> io::Result<Vec<AuditFileEntry>> {
    let log_abs = validate_audit_file_for_retention(workspace_root, log_path)?;
    let parent = log_abs.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログの親ディレクトリがありません",
        )
    })?;
    let base_name = log_abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "監査ログ名が不正です"))?
        .to_string();

    let mut out = Vec::new();
    let dir_meta = match fs::symlink_metadata(parent) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(err) => return Err(err),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログディレクトリにシンボリックリンクは使えません",
        ));
    }
    if !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログディレクトリが不正です",
        ));
    }

    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let generation = if name == base_name {
            0u32
        } else if let Some(suffix) = name.strip_prefix(&format!("{}.", base_name)) {
            match suffix.parse::<u32>() {
                Ok(n) if n >= 1 => n,
                _ => continue,
            }
        } else {
            continue;
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "監査ログにシンボリックリンクは使えません",
            ));
        }
        if !meta.is_file() {
            // ディレクトリ等が紛れ込んでいたら安全側で拒否
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "監査ログ対象に通常ファイル以外が含まれています",
            ));
        }
        // 境界チェック: 正規化後に workspace/log dir 配下であること
        ensure_deletable_audit_file(workspace_root, log_path, &path)?;
        let latest_ts_unix = latest_event_ts_unix(&path)?;
        out.push(AuditFileEntry {
            path,
            generation,
            size_bytes: meta.len(),
            latest_ts_unix,
        });
    }
    out.sort_by_key(|a| a.generation);
    Ok(out)
}

fn latest_event_ts_unix(path: &Path) -> io::Result<Option<u64>> {
    let content = fs::read_to_string(path)?;
    let mut latest = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let event = parse_event_line(line).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "監査ログの内容が破損しています")
        })?;
        latest = Some(match latest {
            Some(prev) => std::cmp::max(prev, event.ts_unix),
            None => event.ts_unix,
        });
    }
    Ok(latest)
}

fn validate_audit_file_for_retention(
    workspace_root: &Path,
    log_path: &Path,
) -> io::Result<PathBuf> {
    // AuditLogの検証ロジックを再利用するため一時インスタンス相当の検証を行う
    let current_dir = std::env::current_dir()?;
    let workspace_abs = if workspace_root.is_absolute() {
        normalize_lexical(workspace_root)
    } else {
        normalize_lexical(&current_dir.join(workspace_root))
    };
    let log_abs = if log_path.is_absolute() {
        normalize_lexical(log_path)
    } else {
        normalize_lexical(&current_dir.join(log_path))
    };
    let canonical_root = canonicalize_allow_missing(&workspace_abs).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログの作業フォルダを確認できません",
        )
    })?;
    let _ = log_abs
        .strip_prefix(&workspace_abs)
        .or_else(|_| log_abs.strip_prefix(&canonical_root))
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "監査ログは作業フォルダの外に保存できません",
            )
        })?;
    Ok(log_abs)
}

fn ensure_deletable_audit_file(
    workspace_root: &Path,
    log_path: &Path,
    candidate: &Path,
) -> io::Result<()> {
    let log_abs = validate_audit_file_for_retention(workspace_root, log_path)?;
    let base_name = log_abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "監査ログ名が不正です"))?;
    let parent = log_abs.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログの親ディレクトリがありません",
        )
    })?;

    let cand_abs = if candidate.is_absolute() {
        normalize_lexical(candidate)
    } else {
        normalize_lexical(&std::env::current_dir()?.join(candidate))
    };
    if cand_abs.parent() != Some(parent) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログディレクトリ外のファイルは削除できません",
        ));
    }
    let name = cand_abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "監査ログ名が不正です"))?;
    let is_match = if name == base_name {
        true
    } else if let Some(suffix) = name.strip_prefix(&format!("{}.", base_name)) {
        matches!(suffix.parse::<u32>(), Ok(n) if n >= 1)
    } else {
        false
    };
    if !is_match {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログ以外のファイルは削除できません",
        ));
    }
    let meta = fs::symlink_metadata(&cand_abs)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログにシンボリックリンクは使えません",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "監査ログ対象が通常ファイルではありません",
        ));
    }
    // workspace境界も再確認
    let current_dir = std::env::current_dir()?;
    let workspace_abs = if workspace_root.is_absolute() {
        normalize_lexical(workspace_root)
    } else {
        normalize_lexical(&current_dir.join(workspace_root))
    };
    let canonical_root = canonicalize_allow_missing(&workspace_abs).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログの作業フォルダを確認できません",
        )
    })?;
    if !cand_abs.starts_with(&workspace_abs) && !cand_abs.starts_with(&canonical_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "監査ログは作業フォルダの外に保存できません",
        ));
    }
    Ok(())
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
        let log = AuditLog::new(&ws).with_limits(900, 2);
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
            assert!(size <= 900, "path={path:?} size={size}");
        }

        let all = read_recent_events_with_rotations(base, 2, 1000).unwrap();
        assert!(
            (4..=10).contains(&all.events.len()),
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
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].ts_unix, 1234);
        assert_eq!(read[0].event_kind, "inspect");
        assert_eq!(read[0].action, "操作メモ");
        assert_eq!(read[0].decision, "approved");
        assert_eq!(read[0].reason, "理由");
        assert_eq!(read[0].detail, "詳細 🚀");
        assert_eq!(read[0].prev_hash.as_deref(), Some(GENESIS_PREV_HASH));
        assert!(read[0].entry_hash.as_deref().is_some_and(|h| h.len() == 64));

        let manual = "{\"ts_unix\":5,\"event_kind\":\"inspect\",\"action\":\"\\u3042\",\"decision\":\"approved\",\"reason\":\"\",\"detail\":\"\"}\n";
        fs::write(log.path(), manual).unwrap();
        let read = log.read_recent_events(1).unwrap();
        assert_eq!(read[0].action, "あ");
        assert!(read[0].prev_hash.is_none());
        assert!(read[0].entry_hash.is_none());
    }

    #[test]
    fn sha256_known_vectors() {
        // FIPS 180-4 / NIST vectors
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb924\
27ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223\
b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hash_chain_verify_ok_for_appended_events() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        for i in 0..5 {
            log.record("inspect", &format!("act-{i}"), "approved", "r", "d")
                .unwrap();
        }
        let report = log.verify().unwrap();
        assert!(report.ok, "issues={:?}", report.issues);
        assert_eq!(report.hashed_lines, 5);
        assert_eq!(report.legacy_lines, 0);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn verify_detects_one_char_tamper() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        for i in 0..3 {
            log.record(
                "inspect",
                &format!("act-{i}"),
                "approved",
                "reason",
                "detail",
            )
            .unwrap();
        }
        let path = log.path().to_path_buf();
        let mut raw = fs::read_to_string(&path).unwrap();
        // Tamper one character in the second line's action field.
        raw = raw.replacen("act-1", "act-2", 1);
        fs::write(&path, raw).unwrap();

        let report = verify_log(&path, DEFAULT_MAX_GENERATIONS).unwrap();
        assert!(!report.ok);
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::Tampered));
        let tampered = report
            .issues
            .iter()
            .find(|i| i.kind == VerifyIssueKind::Tampered)
            .unwrap();
        assert_eq!(tampered.line, 2);
        assert!(tampered.expected.is_some());
        assert!(tampered.actual.is_some());
        assert_ne!(tampered.expected, tampered.actual);
    }

    #[test]
    fn verify_detects_deleted_line() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        for i in 0..4 {
            log.record("inspect", &format!("act-{i}"), "approved", "r", "d")
                .unwrap();
        }
        let path = log.path().to_path_buf();
        let raw = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = raw.lines().collect();
        // Delete the 2nd line (index 1).
        lines.remove(1);
        let mut out = lines.join("\n");
        out.push('\n');
        fs::write(&path, out).unwrap();

        let report = verify_log(&path, DEFAULT_MAX_GENERATIONS).unwrap();
        assert!(!report.ok);
        // The line that followed the deleted one now has a prev_hash mismatch.
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::ChainMismatch));
        let mm = report
            .issues
            .iter()
            .find(|i| i.kind == VerifyIssueKind::ChainMismatch)
            .unwrap();
        assert_eq!(mm.line, 2); // former 3rd line is now line 2
        assert!(mm.expected.is_some());
        assert!(mm.actual.is_some());
    }

    #[test]
    fn verify_detects_reordered_lines() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        for i in 0..3 {
            log.record("inspect", &format!("act-{i}"), "approved", "r", "d")
                .unwrap();
        }
        let path = log.path().to_path_buf();
        let raw = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = raw.lines().collect();
        lines.swap(0, 1);
        let mut out = lines.join("\n");
        out.push('\n');
        fs::write(&path, out).unwrap();

        let report = verify_log(&path, DEFAULT_MAX_GENERATIONS).unwrap();
        assert!(!report.ok);
        assert!(report.issues.iter().any(
            |i| i.kind == VerifyIssueKind::ChainMismatch || i.kind == VerifyIssueKind::Tampered
        ));
    }

    #[test]
    fn append_inherits_last_entry_hash() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        log.record("inspect", "first", "approved", "r", "d")
            .unwrap();
        log.record("inspect", "second", "approved", "r", "d")
            .unwrap();

        let events = log.read_recent_events(10).unwrap();
        assert_eq!(events.len(), 2);
        let first = &events[0];
        let second = &events[1];
        assert_eq!(first.prev_hash.as_deref(), Some(GENESIS_PREV_HASH));
        assert!(first.entry_hash.is_some());
        assert_eq!(second.prev_hash.as_deref(), first.entry_hash.as_deref());
        let recomputed = compute_entry_hash(second.prev_hash.as_deref().unwrap(), second);
        assert_eq!(Some(recomputed), second.entry_hash.clone());
    }

    #[test]
    fn verify_reports_legacy_lines_and_accepts_mixed_log() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        // Write a legacy (no-hash) line manually.
        let legacy = "{\"ts_unix\":1,\"event_kind\":\"inspect\",\"action\":\"old\",\"decision\":\"approved\",\"reason\":\"r\",\"detail\":\"d\"}\n";
        fs::create_dir_all(log.path().parent().unwrap()).unwrap();
        fs::write(log.path(), legacy).unwrap();

        // Append new hashed events; they should chain from genesis (no previous hashed entry).
        log.record("inspect", "new1", "approved", "r", "d").unwrap();
        log.record("inspect", "new2", "approved", "r", "d").unwrap();

        let report = log.verify().unwrap();
        assert!(report.ok, "issues={:?}", report.issues);
        assert_eq!(report.legacy_lines, 1);
        assert_eq!(report.hashed_lines, 2);
        assert!(report.issues.is_empty());

        // Also confirm the new entries chain from genesis (legacy didn't advance chain).
        let events = log.read_recent_events(10).unwrap();
        assert_eq!(events[1].prev_hash.as_deref(), Some(GENESIS_PREV_HASH));
    }

    #[test]
    fn verify_detects_corrupt_json_line() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        log.record("inspect", "ok1", "approved", "r", "d").unwrap();
        log.record("inspect", "ok2", "approved", "r", "d").unwrap();

        let path = log.path().to_path_buf();
        let mut raw = fs::read_to_string(&path).unwrap();
        raw.push_str("{this is not json\n");
        fs::write(&path, raw).unwrap();

        let report = verify_log(&path, DEFAULT_MAX_GENERATIONS).unwrap();
        assert!(!report.ok);
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::CorruptJson));
        let corrupt = report
            .issues
            .iter()
            .find(|i| i.kind == VerifyIssueKind::CorruptJson)
            .unwrap();
        assert_eq!(corrupt.line, 3);
    }

    #[test]
    fn verify_works_across_rotation_boundary() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        // Small limit to force rotation; generous generations to keep the full chain.
        let log = AuditLog::new(&ws).with_limits(500, 10);
        for i in 0..10 {
            log.record(
                "inspect",
                &format!("act-{i}"),
                "approved",
                "reason",
                "detail",
            )
            .unwrap();
        }
        // Ensure rotation actually happened.
        assert!(rotation_path(log.path(), 1).unwrap().exists());

        let report = log.verify().unwrap();
        assert!(report.ok, "issues={:?}", report.issues);
        assert_eq!(report.hashed_lines, 10);
        assert_eq!(report.legacy_lines, 0);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn verify_legacy_only_log_is_ok() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        let legacy = concat!(
            "{\"ts_unix\":1,\"event_kind\":\"inspect\",\"action\":\"a\",\"decision\":\"approved\",\"reason\":\"r\",\"detail\":\"d\"}\n",
            "{\"ts_unix\":2,\"event_kind\":\"inspect\",\"action\":\"b\",\"decision\":\"approved\",\"reason\":\"r\",\"detail\":\"d\"}\n"
        );
        fs::create_dir_all(log.path().parent().unwrap()).unwrap();
        fs::write(log.path(), legacy).unwrap();

        let report = log.verify().unwrap();
        assert!(report.ok);
        assert_eq!(report.legacy_lines, 2);
        assert_eq!(report.hashed_lines, 0);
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
            prev_hash: None,
            entry_hash: None,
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

    fn make_event(ts: u64, detail: &str) -> AuditEvent {
        AuditEvent::new("run", "allow", "ok", "test", detail).with_timestamp(ts)
    }

    #[test]
    fn retention_empty_dir_is_noop() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws);
        let plan = log
            .plan_retention(
                &AuditRetentionPolicy {
                    max_age_secs: Some(10),
                    max_files: Some(1),
                    max_total_bytes: Some(1),
                },
                1_000,
            )
            .unwrap();
        assert!(plan.is_noop());
        assert_eq!(plan.scanned_files, 0);
        assert_eq!(plan.kept_files, 0);
    }

    #[test]
    fn retention_dry_run_does_not_delete_and_boundary_is_inclusive() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws).with_rotation_limits(10_000, 5);
        let base = log.path().to_path_buf();
        fs::create_dir_all(base.parent().unwrap()).unwrap();
        // rotated .1 has old+new timestamps (latest 200), current has 200
        fs::write(
            rotation_path(&base, 1).unwrap(),
            encode_event_line(&make_event(100, "old"))
                + "\n"
                + &encode_event_line(&make_event(200, "new"))
                + "\n",
        )
        .unwrap();
        fs::write(&base, encode_event_line(&make_event(200, "current")) + "\n").unwrap();

        let policy = AuditRetentionPolicy {
            max_age_secs: Some(100),
            max_files: None,
            max_total_bytes: None,
        };
        // age == 100 => keep (boundary)
        let plan = log.plan_retention(&policy, 300).unwrap();
        assert!(
            plan.is_noop(),
            "boundary should be kept: {:?}",
            plan.candidates
        );
        assert!(rotation_path(&base, 1).unwrap().exists());
        assert!(base.exists());

        // age == 101 => expire
        let plan2 = log.plan_retention(&policy, 301).unwrap();
        assert!(!plan2.is_noop());
        // dry-run: files still exist
        assert!(rotation_path(&base, 1).unwrap().exists());
        assert!(base.exists());
        let report = log.apply_retention(&policy, 301).unwrap();
        assert!(report.deleted_files >= 1);
        for c in &report.plan.candidates {
            assert!(!c.path.exists());
        }
    }

    #[test]
    fn retention_selects_oldest_by_file_count_and_total_bytes() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws).with_rotation_limits(10_000, 10);
        let base = log.path().to_path_buf();
        fs::create_dir_all(base.parent().unwrap()).unwrap();
        fs::write(&base, encode_event_line(&make_event(300, "c0")) + "\n").unwrap();
        fs::write(
            rotation_path(&base, 1).unwrap(),
            encode_event_line(&make_event(200, "c1")) + "\n",
        )
        .unwrap();
        fs::write(
            rotation_path(&base, 2).unwrap(),
            encode_event_line(&make_event(100, "c2")) + "\n",
        )
        .unwrap();

        let plan = log
            .plan_retention(
                &AuditRetentionPolicy {
                    max_age_secs: None,
                    max_files: Some(2),
                    max_total_bytes: None,
                },
                300,
            )
            .unwrap();
        assert_eq!(plan.scanned_files, 3);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].generation, 2);
        assert!(plan.candidates[0].reasons.iter().any(|r| r == "max_files"));

        let total = fs::metadata(&base).unwrap().len()
            + fs::metadata(rotation_path(&base, 1).unwrap())
                .unwrap()
                .len()
            + fs::metadata(rotation_path(&base, 2).unwrap())
                .unwrap()
                .len();
        let keep_two = total
            - fs::metadata(rotation_path(&base, 2).unwrap())
                .unwrap()
                .len();
        let plan2 = log
            .plan_retention(
                &AuditRetentionPolicy {
                    max_age_secs: None,
                    max_files: None,
                    max_total_bytes: Some(keep_two),
                },
                300,
            )
            .unwrap();
        assert_eq!(plan2.candidates.len(), 1);
        assert_eq!(plan2.candidates[0].generation, 2);
        assert!(plan2.candidates[0]
            .reasons
            .iter()
            .any(|r| r == "max_total_bytes"));

        let report = log
            .apply_retention(
                &AuditRetentionPolicy {
                    max_age_secs: None,
                    max_files: Some(2),
                    max_total_bytes: None,
                },
                300,
            )
            .unwrap();
        assert_eq!(report.deleted_files, 1);
        assert!(base.exists());
        assert!(rotation_path(&base, 1).unwrap().exists());
        assert!(!rotation_path(&base, 2).unwrap().exists());
    }

    #[test]
    fn retention_rejects_symlink_and_outside_paths_fail_closed() {
        let layout = AuditTestLayout::new();
        let ws = layout.workspace();
        let log = AuditLog::new(&ws).with_rotation_limits(10_000, 5);
        let base = log.path().to_path_buf();
        fs::create_dir_all(base.parent().unwrap()).unwrap();
        fs::write(&base, encode_event_line(&make_event(100, "ok")) + "\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = ws.parent().unwrap().join("audit-ret-outside.jsonl");
            fs::write(&outside, encode_event_line(&make_event(1, "x")) + "\n").unwrap();
            let link = rotation_path(&base, 1).unwrap();
            symlink(&outside, &link).unwrap();
            let err = log
                .plan_retention(
                    &AuditRetentionPolicy {
                        max_age_secs: Some(0),
                        max_files: None,
                        max_total_bytes: None,
                    },
                    200,
                )
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            fs::remove_file(&link).unwrap();
            fs::remove_file(&outside).unwrap();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let layout2 = AuditTestLayout::new();
            let ws2 = layout2.workspace();
            let outside = ws2.parent().unwrap().join("outside-audit-dir");
            fs::create_dir_all(&outside).unwrap();
            symlink(&outside, ws2.join(AUDIT_DIR_NAME)).unwrap();
            let log2 = AuditLog::new(&ws2);
            let err = log2
                .plan_retention(&AuditRetentionPolicy::keep_all(), 0)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }

        let rogue = base.parent().unwrap().join("rogue.txt");
        fs::write(&rogue, "x").unwrap();
        let err =
            ensure_deletable_audit_file(log.workspace_root(), log.path(), &rogue).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(rogue.exists());
    }
}
