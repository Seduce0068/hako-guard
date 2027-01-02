//! スナップショット差分に基づく変更検査レポート。

use crate::guard;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
/// `FileChange` 構造体。
pub struct FileChange {
    pub path: String,
    pub before: String,
    pub after: String,
}

impl FileChange {
    /// `new` を処理する。
    pub fn new(
        path: impl Into<String>,
        before: impl Into<String>,
        after: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            before: before.into(),
            after: after.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
/// `ExecutionArtifact` 構造体。
pub struct ExecutionArtifact {
    pub instruction: String,
    pub executor_id: String,
    pub changed_files: Vec<FileChange>,
    pub before_snippet: String,
    pub after_snippet: String,
}

impl ExecutionArtifact {
    /// `new` を処理する。
    pub fn new(
        instruction: impl Into<String>,
        executor_id: impl Into<String>,
        changed_files: Vec<FileChange>,
    ) -> Self {
        Self {
            instruction: instruction.into(),
            executor_id: executor_id.into(),
            changed_files,
            before_snippet: String::new(),
            after_snippet: String::new(),
        }
    }

    /// `with_snippets` を処理する。
    pub fn with_snippets(
        mut self,
        before_snippet: impl Into<String>,
        after_snippet: impl Into<String>,
    ) -> Self {
        self.before_snippet = before_snippet.into();
        self.after_snippet = after_snippet.into();
        self
    }

    /// `changed_paths` を処理する。
    pub fn changed_paths(&self) -> Vec<&str> {
        self.changed_files
            .iter()
            .map(|change| change.path.as_str())
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// `InspectionVerdict` 列挙型。
pub enum InspectionVerdict {
    Approved,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `InspectionReport` 構造体。
pub struct InspectionReport {
    pub verdict: InspectionVerdict,
    pub not_broken: bool,
    pub matches_instruction: bool,
    pub no_secrets: bool,
    pub reasons: Vec<String>,
}

impl InspectionReport {
    /// `all_passed` を処理する。
    pub fn all_passed(&self) -> bool {
        self.not_broken && self.matches_instruction && self.no_secrets
    }

    /// `is_approved` を処理する。
    pub fn is_approved(&self) -> bool {
        self.verdict == InspectionVerdict::Approved
    }

    /// `format_plain_summary` を処理する。
    pub fn format_plain_summary(&self) -> String {
        let verdict_line = if self.is_approved() {
            "けっか: 合格（そのまま使えます）"
        } else {
            "けっか: 不合格（いったん止めました）"
        };
        let check_line = format!(
            "確認: 壊していない={} / 指示通り={} / 秘密なし={}",
            yes_no(self.not_broken),
            yes_no(self.matches_instruction),
            yes_no(self.no_secrets)
        );
        let detail_line = if self.reasons.is_empty() {
            if self.is_approved() {
                "3つの確認がすべて通りました。".to_string()
            } else {
                "確認に通らない項目がありました。".to_string()
            }
        } else {
            self.reasons.join(" ")
        };
        format!("{}\n{}\n{}", verdict_line, check_line, detail_line)
    }
}

/// `format_plain_summary` を処理する。
pub fn format_plain_summary(report: &InspectionReport) -> String {
    report.format_plain_summary()
}

/// `ReadOnlyInspector` トレイト。
pub trait ReadOnlyInspector {
    fn inspect(&self, artifact: &ExecutionArtifact) -> InspectionReport;

    fn inspector_id(&self) -> &str {
        ""
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `LocalHeuristicInspector` 構造体。
pub struct LocalHeuristicInspector {
    inspector_id: String,
}

impl LocalHeuristicInspector {
    /// `new` を処理する。
    pub fn new(inspector_id: impl Into<String>) -> Self {
        Self {
            inspector_id: inspector_id.into(),
        }
    }

    /// `with_id` を処理する。
    pub fn with_id(inspector_id: impl Into<String>) -> Self {
        Self::new(inspector_id)
    }

    /// `id` を処理する。
    pub fn id(&self) -> &str {
        &self.inspector_id
    }
}

impl Default for LocalHeuristicInspector {
    fn default() -> Self {
        Self::new("local-inspector")
    }
}

impl ReadOnlyInspector for LocalHeuristicInspector {
    fn inspect(&self, artifact: &ExecutionArtifact) -> InspectionReport {
        if artifact.executor_id == self.inspector_id {
            return self_approval_report();
        }
        inspect_artifact(artifact)
    }

    fn inspector_id(&self) -> &str {
        &self.inspector_id
    }
}

/// 自己承認防止付きで任意の読み取り専用検査役を実行する。
pub fn run_inspection(
    inspector: &dyn ReadOnlyInspector,
    artifact: &ExecutionArtifact,
) -> InspectionReport {
    if artifact.executor_id == inspector.inspector_id() {
        return self_approval_report();
    }
    inspector.inspect(artifact)
}

fn self_approval_report() -> InspectionReport {
    InspectionReport {
        verdict: InspectionVerdict::Rejected,
        not_broken: false,
        matches_instruction: false,
        no_secrets: false,
        reasons: vec![
            "実行した役と確認する役が同じため、自己承認として合格にできません。".to_string(),
        ],
    }
}

fn inspect_artifact(artifact: &ExecutionArtifact) -> InspectionReport {
    let not_broken = check_not_broken(artifact);
    let matches_instruction = check_matches_instruction(artifact);
    let no_secrets = check_no_secrets(artifact);

    let mut reasons = Vec::new();
    if !not_broken {
        reasons.push("変更後の内容が壊れている可能性があります。".to_string());
    }
    if !matches_instruction {
        reasons.push("変更内容が指示と合っているか確認できませんでした。".to_string());
    }
    if !no_secrets {
        reasons.push("秘密情報が含まれている可能性があります。".to_string());
    }
    let approved = not_broken && matches_instruction && no_secrets;
    InspectionReport {
        verdict: if approved {
            InspectionVerdict::Approved
        } else {
            InspectionVerdict::Rejected
        },
        not_broken,
        matches_instruction,
        no_secrets,
        reasons,
    }
}

fn check_not_broken(artifact: &ExecutionArtifact) -> bool {
    for change in &artifact.changed_files {
        if !is_safe_relative_path(&change.path) {
            return false;
        }
        if !delimiters_balanced(&change.after) {
            return false;
        }
    }
    delimiters_balanced(&artifact.after_snippet)
}

fn is_safe_relative_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains("..")
        || trimmed.contains('\\')
    {
        return false;
    }
    !trimmed.chars().any(char::is_control)
}

fn delimiters_balanced(text: &str) -> bool {
    if text.contains("<<<<<<<") || text.contains(">>>>>>>") {
        return false;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut stack: Vec<char> = Vec::new();
    let mut index = 0;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut quote: Option<char> = None;
    while index < chars.len() {
        let ch = chars[index];
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
            }
            index += 1;
            continue;
        }
        if in_block_comment {
            if ch == '*' && chars.get(index + 1) == Some(&'/') {
                in_block_comment = false;
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(active_quote) = quote {
            if ch == '\\' {
                index += 2;
                continue;
            }
            if ch == active_quote {
                quote = None;
            }
            index += 1;
            continue;
        }
        match ch {
            '"' | '`' => {
                quote = Some(ch);
                index += 1;
            }
            '\'' => {
                if let Some(next) = skip_char_literal(&chars, index) {
                    index = next;
                } else {
                    index += 1;
                    while index < chars.len() && is_ident_continue(chars[index]) {
                        index += 1;
                    }
                }
            }
            '/' if chars.get(index + 1) == Some(&'/') => {
                in_line_comment = true;
                index += 2;
            }
            '/' if chars.get(index + 1) == Some(&'*') => {
                in_block_comment = true;
                index += 2;
            }
            '{' | '(' | '[' => {
                stack.push(ch);
                index += 1;
            }
            '}' => {
                if stack.pop() != Some('{') {
                    return false;
                }
                index += 1;
            }
            ')' => {
                if stack.pop() != Some('(') {
                    return false;
                }
                index += 1;
            }
            ']' => {
                if stack.pop() != Some('[') {
                    return false;
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    quote.is_none() && !in_block_comment && stack.is_empty()
}

fn skip_char_literal(chars: &[char], quote_index: usize) -> Option<usize> {
    let next = quote_index + 1;
    let first = *chars.get(next)?;
    if first == '\\' {
        let mut cursor = next + 1;
        let escaped = *chars.get(cursor)?;
        if escaped == 'u' && chars.get(cursor + 1) == Some(&'{') {
            cursor += 2;
            while cursor < chars.len() && chars[cursor] != '}' {
                cursor += 1;
            }
            if cursor >= chars.len() {
                return None;
            }
            cursor += 1;
        } else if escaped == 'x' {
            cursor += 1;
            let mut digits = 0;
            while cursor < chars.len() && digits < 2 && chars[cursor].is_ascii_hexdigit() {
                cursor += 1;
                digits += 1;
            }
            if digits != 2 {
                return None;
            }
        } else {
            cursor += 1;
        }
        if chars.get(cursor) == Some(&'\'') {
            Some(cursor + 1)
        } else {
            None
        }
    } else if chars.get(next + 1) == Some(&'\'') {
        Some(next + 2)
    } else {
        None
    }
}

fn is_ident_continue(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn check_no_secrets(artifact: &ExecutionArtifact) -> bool {
    for change in &artifact.changed_files {
        if contains_secret(&change.after) || contains_secret(&change.before) {
            return false;
        }
    }
    !contains_secret(&artifact.after_snippet) && !contains_secret(&artifact.before_snippet)
}

fn contains_secret(text: &str) -> bool {
    if guard::detect_secret(text).is_some() {
        return true;
    }
    for prefix in [
        "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "sk_live_", "rk_live_",
    ] {
        let mut search = 0;
        while let Some(pos) = find_subslice(text, prefix, search) {
            let suffix_start = pos + prefix.len();
            let end = suffix_end(text, suffix_start);
            if end - suffix_start >= 10 {
                return true;
            }
            search = pos + 1;
        }
    }
    has_jwt(text) || has_basic_auth_url(text)
}

fn find_subslice(text: &str, needle: &str, from: usize) -> Option<usize> {
    if from >= text.len() {
        return None;
    }
    text[from..].find(needle).map(|offset| from + offset)
}

fn suffix_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = start;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
    {
        end += 1;
    }
    end
}

fn has_jwt(text: &str) -> bool {
    let mut search = 0;
    while let Some(pos) = find_subslice(text, "eyJ", search) {
        let bytes = text.as_bytes();
        let mut cursor = pos;
        let mut ok = true;
        for segment in 0..3 {
            let start = cursor;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric()
                    || bytes[cursor] == b'_'
                    || bytes[cursor] == b'-')
            {
                cursor += 1;
            }
            let min_len = if segment == 0 {
                4
            } else if segment == 1 {
                2
            } else {
                1
            };
            if cursor - start < min_len {
                ok = false;
                break;
            }
            if segment < 2 {
                if bytes.get(cursor) == Some(&b'.') {
                    cursor += 1;
                } else {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return true;
        }
        search = pos + 1;
    }
    false
}

fn has_basic_auth_url(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut search = 0;
    while let Some(pos) = find_subslice(text, "://", search) {
        let authority_start = pos + 3;
        let mut end = authority_start;
        while end < bytes.len()
            && !matches!(
                bytes[end],
                b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
            )
        {
            end += 1;
        }
        if let Some(at_offset) = bytes[authority_start..end]
            .iter()
            .position(|&byte| byte == b'@')
        {
            let userinfo = &bytes[authority_start..authority_start + at_offset];
            if let Some(colon) = userinfo.iter().position(|&byte| byte == b':') {
                if colon > 0 && colon + 1 < userinfo.len() {
                    return true;
                }
            }
        }
        search = pos + 3;
    }
    false
}

fn check_matches_instruction(artifact: &ExecutionArtifact) -> bool {
    let instruction = artifact.instruction.trim();
    if instruction.is_empty() {
        return false;
    }
    let mut combined = String::new();
    for change in &artifact.changed_files {
        combined.push_str(&change.path);
        combined.push('\n');
        combined.push_str(&change.after);
        combined.push('\n');
    }
    combined.push_str(&artifact.after_snippet);
    combined.push('\n');
    combined.push_str(&artifact.before_snippet);
    let combined_lower = combined.to_lowercase();
    let instruction_lower = instruction.to_lowercase();

    let (path_tokens, word_tokens) = extraction_tokens(&instruction_lower);
    if path_tokens.is_empty() && word_tokens.is_empty() {
        return !artifact.changed_files.is_empty() || !artifact.after_snippet.trim().is_empty();
    }
    if !path_tokens.is_empty() {
        return path_tokens
            .iter()
            .all(|token| token_matches(token, &combined_lower));
    }
    if word_tokens.is_empty() {
        return !artifact.changed_files.is_empty() || !artifact.after_snippet.trim().is_empty();
    }
    word_tokens
        .iter()
        .any(|token| token_matches(token, &combined_lower))
}

fn extraction_tokens(instruction: &str) -> (Vec<String>, Vec<String>) {
    let mut path_tokens = Vec::new();
    let mut word_tokens = Vec::new();
    for raw in instruction.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';'
                    | ':'
                    | '!'
                    | '?'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '"'
                    | '\''
                    | '「'
                    | '」'
                    | '、'
                    | '。'
            )
    }) {
        let token = raw.trim_matches(|c: char| {
            matches!(
                c,
                '。' | '、'
                    | '「'
                    | '」'
                    | '『'
                    | '』'
                    | '（'
                    | '）'
                    | '"'
                    | '\''
                    | ','
                    | ';'
                    | ':'
            )
        });
        if token.is_empty() {
            continue;
        }
        let lower = token.to_lowercase();
        let (candidate, is_path) = split_path_token(&lower);
        if is_path {
            if is_significant_token(&candidate) && !path_tokens.contains(&candidate) {
                path_tokens.push(candidate);
            }
            continue;
        }
        for segment in split_japanese_runs(&lower) {
            if is_significant_token(&segment) && !word_tokens.contains(&segment) {
                word_tokens.push(segment);
            }
        }
    }
    (path_tokens, word_tokens)
}

fn split_japanese_runs(token: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    for ch in token.chars() {
        let delimiter = ('\u{3040}'..='\u{309F}').contains(&ch)
            || matches!(
                ch,
                '、' | '。' | '「' | '」' | '『' | '』' | '（' | '）' | '！' | '？' | '・' | '〜'
            );
        if delimiter {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

fn is_significant_token(token: &str) -> bool {
    const STOPWORDS: &[&str] = &[
        "the", "and", "for", "with", "this", "that", "please", "to", "in", "of", "on", "a", "an",
        "is", "are", "be", "it", "or", "should", "must", "from", "into", "add", "added", "adds",
        "update", "updated", "updates", "change", "changed", "changes", "create", "created",
        "make", "made", "write", "written", "fix", "fixed", "use", "using", "new", "old", "file",
        "files", "code",
    ];
    if STOPWORDS.contains(&token) {
        return false;
    }
    let minimum = if token.is_ascii() { 3 } else { 2 };
    token.chars().count() >= minimum
}

fn split_path_token(token: &str) -> (String, bool) {
    let directory = token.rsplit('/').next().unwrap_or(token);
    if let Some((stem, extension)) = directory.rsplit_once('.') {
        if !stem.is_empty()
            && !extension.is_empty()
            && extension.len() <= 5
            && extension.chars().all(|c| c.is_ascii_alphabetic())
        {
            return (directory.to_string(), true);
        }
    }
    (directory.to_string(), false)
}

fn token_matches(token: &str, haystack: &str) -> bool {
    if haystack.contains(token) {
        return true;
    }
    if token.chars().all(|c| c.is_ascii_alphabetic()) && token.len() >= 4 {
        let stem: String = token.chars().take(4).collect();
        if haystack.contains(&stem) {
            return true;
        }
    }
    false
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "OK"
    } else {
        "NG"
    }
}

/// 変更件数サマリー（読み取り専用レポート用）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangeSummary {
    /// 追加（before が空で after がある）とみなした件数。
    pub added: usize,
    /// 変更（before/after ともに非空）とみなした件数。
    pub modified: usize,
    /// 削除（after が空で before がある）とみなした件数。
    pub deleted: usize,
    /// 総件数。
    pub total: usize,
}

impl ChangeSummary {
    /// 変更一覧から件数を集計する（副作用なし）。
    pub fn from_changes(changes: &[FileChange]) -> Self {
        let mut summary = Self::default();
        for change in changes {
            summary.total += 1;
            let before_empty = change.before.is_empty();
            let after_empty = change.after.is_empty();
            match (before_empty, after_empty) {
                (true, false) => summary.added += 1,
                (false, true) => summary.deleted += 1,
                _ => summary.modified += 1,
            }
        }
        summary
    }
}

/// 予算/監査整合の要約（呼び出し側が収集した状態を渡す）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAuditSummary {
    /// 予算状態の要約（例: ok/warn/block/unknown）。
    pub budget_state: String,
    /// 監査状態の要約（例: ok/issue/unknown）。
    pub audit_state: String,
    /// 予算と監査の整合が取れているとみなせるか。
    pub consistent: bool,
    /// 補足メモ（機密は出力時にマスクされる）。
    pub notes: Vec<String>,
}

impl BudgetAuditSummary {
    /// 不明（未評価）状態を作る。
    pub fn unknown() -> Self {
        Self {
            budget_state: "unknown".to_string(),
            audit_state: "unknown".to_string(),
            consistent: false,
            notes: vec!["予算/監査の状態は未指定です。".to_string()],
        }
    }
}

impl Default for BudgetAuditSummary {
    fn default() -> Self {
        Self::unknown()
    }
}

/// 読み取り専用の差分レポート（安定した text/JSON 出力向け）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectorDiffReport {
    /// 検査の最終判定。
    pub verdict: InspectionVerdict,
    /// 壊れていないか。
    pub not_broken: bool,
    /// 指示と一致しているか。
    pub matches_instruction: bool,
    /// 秘密情報がないか。
    pub no_secrets: bool,
    /// 変更件数サマリー。
    pub changes: ChangeSummary,
    /// 機密パターン検出有無（`!no_secrets`）。
    pub secret_detected: bool,
    /// 予算/監査整合の要約。
    pub budget_audit: BudgetAuditSummary,
    /// 判定理由（機密は出力時にマスク）。
    pub reasons: Vec<String>,
}

impl InspectorDiffReport {
    /// `ExecutionArtifact` から読み取り専用レポートを生成する（副作用なし）。
    pub fn from_artifact(artifact: &ExecutionArtifact, budget_audit: BudgetAuditSummary) -> Self {
        let inspection = inspect_artifact(artifact);
        let changes = ChangeSummary::from_changes(&artifact.changed_files);
        let secret_detected = !inspection.no_secrets;
        Self {
            verdict: inspection.verdict,
            not_broken: inspection.not_broken,
            matches_instruction: inspection.matches_instruction,
            no_secrets: inspection.no_secrets,
            changes,
            secret_detected,
            budget_audit,
            reasons: inspection.reasons,
        }
    }

    /// 安定したプレーンテキスト形式で出力する（機密はマスク）。
    pub fn to_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "verdict: {}",
            if self.verdict == InspectionVerdict::Approved {
                "approved"
            } else {
                "rejected"
            }
        ));
        lines.push(format!("not_broken: {}", self.not_broken));
        lines.push(format!("matches_instruction: {}", self.matches_instruction));
        lines.push(format!("no_secrets: {}", self.no_secrets));
        lines.push(format!(
            "changes: total={} added={} modified={} deleted={}",
            self.changes.total, self.changes.added, self.changes.modified, self.changes.deleted
        ));
        lines.push(format!("secret_detected: {}", self.secret_detected));
        lines.push(format!(
            "budget_audit: budget_state={} audit_state={} consistent={}",
            mask_text(&self.budget_audit.budget_state),
            mask_text(&self.budget_audit.audit_state),
            self.budget_audit.consistent
        ));
        if self.budget_audit.notes.is_empty() {
            lines.push("budget_audit_notes: (none)".to_string());
        } else {
            for note in &self.budget_audit.notes {
                lines.push(format!("budget_audit_note: {}", mask_text(note)));
            }
        }
        if self.reasons.is_empty() {
            lines.push("reasons: (none)".to_string());
        } else {
            for reason in &self.reasons {
                lines.push(format!("reason: {}", mask_text(reason)));
            }
        }
        lines.join("\n")
    }

    /// 安定したJSON形式で出力する（機密はマスク、副作用なし）。
    pub fn to_json(&self) -> String {
        let mut notes = String::from("[");
        for (i, note) in self.budget_audit.notes.iter().enumerate() {
            if i > 0 {
                notes.push(',');
            }
            notes.push_str(&json_string(&mask_text(note)));
        }
        notes.push(']');

        let mut reasons = String::from("[");
        for (i, reason) in self.reasons.iter().enumerate() {
            if i > 0 {
                reasons.push(',');
            }
            reasons.push_str(&json_string(&mask_text(reason)));
        }
        reasons.push(']');

        format!(
            "{{\"verdict\":{},\"not_broken\":{},\"matches_instruction\":{},\"no_secrets\":{},\"changes\":{{\"total\":{},\"added\":{},\"modified\":{},\"deleted\":{}}},\"secret_detected\":{},\"budget_audit\":{{\"budget_state\":{},\"audit_state\":{},\"consistent\":{},\"notes\":{}}},\"reasons\":{}}}",
            json_string(if self.verdict == InspectionVerdict::Approved {
                "approved"
            } else {
                "rejected"
            }),
            self.not_broken,
            self.matches_instruction,
            self.no_secrets,
            self.changes.total,
            self.changes.added,
            self.changes.modified,
            self.changes.deleted,
            self.secret_detected,
            json_string(&mask_text(&self.budget_audit.budget_state)),
            json_string(&mask_text(&self.budget_audit.audit_state)),
            self.budget_audit.consistent,
            notes,
            reasons
        )
    }
}

fn mask_text(input: &str) -> String {
    let redacted = crate::escape_hatch::redact_diagnostic_log(input);
    redacted.replace('\r', "\\r").replace('\n', "\\n")
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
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
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_artifact(
        executor: &str,
        inspector: &str,
    ) -> (ExecutionArtifact, LocalHeuristicInspector) {
        let artifact = ExecutionArtifact::new(
            "greeting.txt に挨拶を追加して",
            executor,
            vec![FileChange::new(
                "greeting.txt",
                "old text",
                "pub fn greeting() { println!(\"こんにちは\"); }",
            )],
        )
        .with_snippets(
            "old text",
            "pub fn greeting() { println!(\"こんにちは\"); }",
        );
        (artifact, LocalHeuristicInspector::new(inspector))
    }

    #[test]
    fn approves_clean_artifact_and_formats_three_line_summary() {
        let (artifact, inspector) = clean_artifact("executor-1", "inspector-1");
        let report = inspector.inspect(&artifact);
        assert_eq!(report.verdict, InspectionVerdict::Approved);
        assert!(report.not_broken);
        assert!(report.matches_instruction);
        assert!(report.no_secrets);
        assert!(report.is_approved());
        assert!(report.all_passed());

        let summary = report.format_plain_summary();
        let lines: Vec<&str> = summary.lines().collect();
        assert!(lines.len() <= 3, "summary={summary}");
        assert!(summary.contains("壊していない"));
        assert!(summary.contains("指示通り"));
        assert!(summary.contains("秘密なし"));
        assert!(summary.contains("合格"));
        assert_eq!(summary, format_plain_summary(&report));
    }

    #[test]
    fn rejects_self_approval_fail_closed() {
        let (artifact, inspector) = clean_artifact("same-agent", "same-agent");
        let report = inspector.inspect(&artifact);
        assert_eq!(report.verdict, InspectionVerdict::Rejected);
        assert!(!report.not_broken);
        assert!(!report.matches_instruction);
        assert!(!report.no_secrets);
        assert!(!report.all_passed());
        let summary = report.format_plain_summary();
        assert!(summary.lines().count() <= 3);
        assert!(summary.contains("不合格"));
        assert!(summary.contains("同じ"));

        let wrapped = run_inspection(&inspector, &artifact);
        assert_eq!(wrapped.verdict, InspectionVerdict::Rejected);
    }

    #[test]
    fn rejects_when_secret_is_in_changed_content() {
        let artifact = ExecutionArtifact::new(
            "api.txt にサンプルを追加",
            "executor-1",
            vec![FileChange::new(
                "api.txt",
                "",
                "token=ghp_1234567890abcdef\n-----BEGIN RSA PRIVATE KEY-----\nabc",
            )],
        );
        let inspector = LocalHeuristicInspector::new("inspector-1");
        let report = inspector.inspect(&artifact);
        assert_eq!(report.verdict, InspectionVerdict::Rejected);
        assert!(!report.no_secrets);
        assert!(report.not_broken);
        assert!(report.matches_instruction);
        let summary = report.format_plain_summary();
        assert!(summary.contains("秘密なし=NG"));
        assert!(summary.lines().count() <= 3);
    }

    #[test]
    fn rejects_when_instruction_and_changes_mismatch() {
        let artifact = ExecutionArtifact::new(
            "Update greeting.txt with welcome message",
            "executor-1",
            vec![FileChange::new(
                "unrelated.txt",
                "",
                "completely different content",
            )],
        );
        let inspector = LocalHeuristicInspector::new("inspector-1");
        let report = inspector.inspect(&artifact);
        assert_eq!(report.verdict, InspectionVerdict::Rejected);
        assert!(!report.matches_instruction);
        let summary = report.format_plain_summary();
        assert!(summary.contains("指示通り=NG"));
    }

    #[test]
    fn detects_broken_syntax_and_unsafe_paths() {
        let inspector = LocalHeuristicInspector::new("inspector-1");
        let broken = ExecutionArtifact::new(
            "note.txt update",
            "executor-1",
            vec![FileChange::new("note.txt", "", "fn main() {")],
        );
        let report = inspector.inspect(&broken);
        assert!(!report.not_broken);
        assert_eq!(report.verdict, InspectionVerdict::Rejected);

        let conflict = ExecutionArtifact::new(
            "note.txt update",
            "executor-1",
            vec![FileChange::new(
                "note.txt",
                "",
                "<<<<<<< HEAD\nnote\n=======\nother\n>>>>>>> branch",
            )],
        );
        assert!(!inspector.inspect(&conflict).not_broken);

        let traversal = ExecutionArtifact::new(
            "note.txt update",
            "executor-1",
            vec![FileChange::new("../outside.txt", "", "note")],
        );
        assert!(!inspector.inspect(&traversal).not_broken);
    }

    #[test]
    fn ignores_delimiters_inside_strings_and_comments() {
        let artifact = ExecutionArtifact::new(
            "greeting.txt に挨拶を追加",
            "executor-1",
            vec![FileChange::new(
                "greeting.txt",
                "",
                "// comment {\nlet s = \"{{\";\npub fn greeting() { println!(\"{}\", s); }",
            )],
        );
        let inspector = LocalHeuristicInspector::new("inspector-1");
        let report = inspector.inspect(&artifact);
        assert!(report.not_broken, "report={report:?}");
        assert_eq!(report.verdict, InspectionVerdict::Approved);
    }

    #[test]
    fn empty_instruction_or_empty_change_is_rejected() {
        let inspector = LocalHeuristicInspector::new("inspector-1");
        let empty_instruction = ExecutionArtifact::new(
            "   ",
            "executor-1",
            vec![FileChange::new("note.txt", "", "hello")],
        );
        assert!(!inspector.inspect(&empty_instruction).matches_instruction);

        let empty_path = ExecutionArtifact::new(
            "note.txt を作成",
            "executor-1",
            vec![FileChange::new("", "", "hello")],
        );
        let report = inspector.inspect(&empty_path);
        assert!(!report.not_broken);
        assert_eq!(report.verdict, InspectionVerdict::Rejected);
    }

    #[test]
    fn inspection_is_deterministic_and_trait_object_safe() {
        let (artifact, inspector) = clean_artifact("executor-1", "inspector-1");
        let first = inspector.inspect(&artifact);
        let second = inspector.inspect(&artifact);
        assert_eq!(first, second);

        let boxed: Box<dyn ReadOnlyInspector> = Box::new(LocalHeuristicInspector::default());
        let report = boxed.inspect(&artifact);
        assert_eq!(report.verdict, InspectionVerdict::Approved);
        assert_eq!(boxed.inspector_id(), "local-inspector");
    }

    #[test]
    fn rejects_secret_when_using_broader_patterns() {
        let inspector = LocalHeuristicInspector::new("inspector-1");
        for secret in [
            "xoxb-1234567890-abcdefghij",
            "sk_live_1234567890abcdef", // betterleaks:allow
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", // betterleaks:allow
            "https://user:password@example.invalid/path",
        ] {
            let artifact = ExecutionArtifact::new(
                "note.txt を更新",
                "executor-1",
                vec![FileChange::new("note.txt", "", secret)],
            );
            let report = inspector.inspect(&artifact);
            assert!(!report.no_secrets, "secret not detected: {secret}");
        }
    }

    #[test]
    fn delimiters_balanced_accepts_odd_lifetime_annotations() {
        let cases = [
            "struct S<'a>(&'a str);",
            "fn f<'a>(x: &'a str) -> &'a str { x }",
            "impl<'a, 'b> Wrap<'a, 'b> { fn get(&'a self) -> &'b str { \"\" } }",
            "let c = '{'; let d = '}'; let e = '\\n'; let f = '\\'';",
        ];
        for code in cases {
            assert!(delimiters_balanced(code), "code={code}");
        }
        assert!(!delimiters_balanced("fn f<'a>(x: &'a str) -> &'a str { x"));
        assert!(!delimiters_balanced("let c = '{'; fn open() {"));
    }

    #[test]
    fn lifetimes_do_not_mark_artifact_as_broken() {
        let inspector = LocalHeuristicInspector::new("inspector-1");
        for after in [
            "struct S<'a>(&'a str);",
            "fn f<'a>(x: &'a str) -> &'a str { x }",
        ] {
            let artifact = ExecutionArtifact::new(
                "node.rs を更新",
                "executor-1",
                vec![FileChange::new("node.rs", "", after)],
            );
            let report = inspector.inspect(&artifact);
            assert!(report.not_broken, "after={after} report={report:?}");
            assert_eq!(report.verdict, InspectionVerdict::Approved);
        }
        let broken = ExecutionArtifact::new(
            "node.rs を更新",
            "executor-1",
            vec![FileChange::new("node.rs", "", "fn f<'a>(x: &'a str) { x")],
        );
        assert!(!inspector.inspect(&broken).not_broken);
    }

    #[test]
    fn plain_summary_never_exceeds_three_lines() {
        let reports = [
            InspectionReport {
                verdict: InspectionVerdict::Rejected,
                not_broken: true,
                matches_instruction: false,
                no_secrets: true,
                reasons: vec!["理由1".to_string(), "理由2".to_string()],
            },
            InspectionReport {
                verdict: InspectionVerdict::Approved,
                not_broken: true,
                matches_instruction: true,
                no_secrets: true,
                reasons: Vec::new(),
            },
        ];
        for report in reports {
            let summary = report.format_plain_summary();
            assert!(!summary.is_empty());
            assert!(summary.lines().count() <= 3);
            for label in ["壊していない", "指示通り", "秘密なし"] {
                assert!(summary.contains(label));
            }
        }
    }

    #[test]
    fn diff_report_empty_state_is_stable_and_read_only() {
        let temp = std::env::temp_dir().join(format!("hako-inspector-m24-{}", std::process::id()));
        std::fs::create_dir_all(&temp).expect("temp dir");
        let before: Vec<String> = std::fs::read_dir(&temp)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();

        let artifact = ExecutionArtifact::new("   ", "executor-1", Vec::new());
        let report = InspectorDiffReport::from_artifact(&artifact, BudgetAuditSummary::unknown());
        assert_eq!(report.verdict, InspectionVerdict::Rejected);
        assert_eq!(report.changes.total, 0);
        assert_eq!(report.changes.added, 0);
        assert_eq!(report.changes.modified, 0);
        assert_eq!(report.changes.deleted, 0);
        assert!(!report.secret_detected);
        assert_eq!(report.budget_audit.budget_state, "unknown");
        assert_eq!(report.budget_audit.audit_state, "unknown");
        assert!(!report.budget_audit.consistent);

        let text = report.to_text();
        assert!(text.contains("verdict: rejected"));
        assert!(text.contains("changes: total=0 added=0 modified=0 deleted=0"));
        assert!(text.contains("secret_detected: false"));
        assert!(text
            .contains("budget_audit: budget_state=unknown audit_state=unknown consistent=false"));
        assert!(text.contains("budget_audit_note: 予算/監査の状態は未指定です。"));

        let json = report.to_json();
        assert!(json.contains("\"verdict\":\"rejected\""));
        assert!(json.contains("\"changes\":{\"total\":0,\"added\":0,\"modified\":0,\"deleted\":0}"));
        assert!(json.contains("\"secret_detected\":false"));
        assert!(json.contains("\"budget_audit\":{\"budget_state\":\"unknown\",\"audit_state\":\"unknown\",\"consistent\":false"));

        let after: Vec<String> = std::fs::read_dir(&temp)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(before, after, "diff report must not create files");
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn diff_report_counts_changes_and_budget_audit_summary() {
        let artifact = ExecutionArtifact::new(
            "note.txt を更新",
            "executor-1",
            vec![
                FileChange::new("added.txt", "", "new"),
                FileChange::new("mod.txt", "old", "new"),
                FileChange::new("gone.txt", "old", ""),
                FileChange::new("same.txt", "", ""),
            ],
        );
        let budget_audit = BudgetAuditSummary {
            budget_state: "ok".to_string(),
            audit_state: "ok".to_string(),
            consistent: true,
            notes: vec!["予算と監査は整合".to_string()],
        };
        let report = InspectorDiffReport::from_artifact(&artifact, budget_audit);
        assert_eq!(report.changes.total, 4);
        assert_eq!(report.changes.added, 1);
        assert_eq!(report.changes.modified, 2); // "same.txt" counts as modified (both empty) - stable classification
        assert_eq!(report.changes.deleted, 1);
        assert!(!report.secret_detected);
        let text = report.to_text();
        assert!(text.contains("changes: total=4 added=1 modified=2 deleted=1"));
        assert!(text.contains("budget_audit: budget_state=ok audit_state=ok consistent=true"));
        assert!(text.contains("budget_audit_note: 予算と監査は整合"));
        let json = report.to_json();
        assert!(json.contains("\"total\":4,\"added\":1,\"modified\":2,\"deleted\":1"));
        assert!(json.contains("\"consistent\":true"));
    }

    #[test]
    fn diff_report_masks_secrets_in_output() {
        let secret = format!("ghp_{}", "1234567890abcdef1234567890abcdef");
        let artifact = ExecutionArtifact::new(
            "note.txt を更新",
            "executor-1",
            vec![FileChange::new("note.txt", "", format!("token={secret}"))],
        );
        let budget_audit = BudgetAuditSummary {
            budget_state: format!("warn:{secret}"),
            audit_state: "issue".to_string(),
            consistent: false,
            notes: vec![format!("audit leaked {secret}")],
        };
        let report = InspectorDiffReport::from_artifact(&artifact, budget_audit);
        assert!(report.secret_detected);
        assert!(!report.no_secrets);

        let text = report.to_text();
        assert!(!text.contains(&secret), "text leaked secret: {text}");
        assert!(text.contains("secret_detected: true"));
        assert!(text.contains("[REDACTED]"));

        let json = report.to_json();
        assert!(!json.contains(&secret), "json leaked secret: {json}");
        assert!(json.contains("\"secret_detected\":true"));
        assert!(json.contains("[REDACTED]"));
    }
}
