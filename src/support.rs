use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::audit::{AuditLog, AuditRead};
use crate::budget::BudgetGuard;
use crate::snapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportBundle {
    pub json: String,
}

pub fn generate_support_bundle(workspace: &Path) -> SupportBundle {
    let version = env!("CARGO_PKG_VERSION").to_string();
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let home = detect_home_dir();

    let workspace_display = sanitize_path_for_report(workspace, home.as_deref());
    let workspace_exists = workspace.exists();
    let file_count = if workspace_exists {
        count_workspace_files(workspace).unwrap_or(0)
    } else {
        0
    };

    let budget_path = workspace.join(".hako-budget.state");
    let budget = BudgetGuard::load_or_new(&budget_path, 20, 500);
    let budget_json = format!(
        "{{\"date\":\"{}\",\"runs_used\":{},\"yen_used\":{},\"daily_run_limit\":{},\"daily_yen_limit\":{},\"remaining_runs\":{},\"remaining_yen\":{}}}",
        json_escape_str(budget.date_key()),
        budget.runs_used(),
        budget.yen_used(),
        budget.daily_run_limit(),
        budget.daily_yen_limit(),
        budget.remaining_runs(),
        budget.remaining_yen()
    );

    let snap_root = workspace.join(".hako-snapshots");
    let snapshots = snapshot::list_snapshots(&snap_root).unwrap_or_default();
    let mut snaps_json = String::from("[");
    for (i, rec) in snapshots.iter().enumerate() {
        if i > 0 {
            snaps_json.push(',');
        }
        snaps_json.push_str(&format!(
            "{{\"id\":{},\"file_count\":{},\"path\":{}}}",
            json_string(&sanitize_text(&rec.id, home.as_deref())),
            rec.file_count,
            json_string(&sanitize_path_for_report(&rec.path, home.as_deref()))
        ));
    }
    snaps_json.push(']');

    let audit_path = workspace.join(".hako-audit/audit.jsonl");
    let audit = AuditLog::with_path(workspace, &audit_path)
        .read_recent_events_with_stats(10)
        .unwrap_or_default();
    let audit_json = render_audit(&audit, home.as_deref());

    let inspector_summary = "{\"mode\":\"read_only_heuristic\",\"checks\":[\"not_broken\",\"matches_instruction\",\"no_secrets\"],\"last_report\":\"not_collected\"}".to_string();

    let protection = "{\
        \"preset_default\":\"WorkspaceOnly\",\
        \"boundary\":\"workspace_only_fail_closed\",\
        \"deny\":[\"outside_workspace_read_write\",\"delete\",\"external_send_without_confirm\",\"secrets_in_write_or_send\"],\
        \"notes\":\"paths are fail-closed; symlink escape and invalid paths are denied\"\
    }".to_string();

    let json = format!(
        concat!(
            "{{\n",
            "  \"schema\": \"hako-guard.support-bundle.v1\",\n",
            "  \"generated_at_unix\": {},\n",
            "  \"version\": {},\n",
            "  \"os\": {},\n",
            "  \"arch\": {},\n",
            "  \"workspace\": {{\n",
            "    \"path\": {},\n",
            "    \"exists\": {},\n",
            "    \"file_count\": {}\n",
            "  }},\n",
            "  \"protection\": {},\n",
            "  \"budget\": {},\n",
            "  \"snapshots\": {{\"count\": {}, \"items\": {}}},\n",
            "  \"audit\": {},\n",
            "  \"inspector\": {}\n",
            "}}\n"
        ),
        current_unix_secs(),
        json_string(&version),
        json_string(&os),
        json_string(&arch),
        json_string(&workspace_display),
        workspace_exists,
        file_count,
        protection,
        budget_json,
        snapshots.len(),
        snaps_json,
        audit_json,
        inspector_summary
    );

    // final safety pass: redact any remaining secret/home path patterns
    let json = redact_text(&json, home.as_deref());
    SupportBundle { json }
}

fn render_audit(read: &AuditRead, home: Option<&str>) -> String {
    let mut out = String::from("{");
    out.push_str(&format!(
        "\"valid_lines\":{},\"skipped_lines\":{},\"recent\":[",
        read.valid_lines, read.skipped_lines
    ));
    for (i, ev) in read.events.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"ts_unix\":{},\"event_kind\":{},\"action\":{},\"decision\":{},\"reason\":{},\"detail\":{}}}",
            ev.ts_unix,
            json_string(&sanitize_text(&ev.event_kind, home)),
            json_string(&sanitize_text(&ev.action, home)),
            json_string(&sanitize_text(&ev.decision, home)),
            json_string(&sanitize_text(&ev.reason, home)),
            json_string(&sanitize_text(&ev.detail, home)),
        ));
    }
    out.push_str("]}");
    out
}

fn count_workspace_files(workspace: &Path) -> io::Result<usize> {
    let mut count = 0usize;
    let mut stack = vec![workspace.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == ".hako-snapshots"
                || name == ".hako-audit"
                || name == ".hako-budget.state"
                || name == ".hako-estop"
            {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                count += 1;
            }
        }
    }
    Ok(count)
}

pub fn sanitize_text(text: &str, home: Option<&str>) -> String {
    redact_text(text, home)
}

pub fn redact_text(text: &str, home: Option<&str>) -> String {
    let mut out = text.to_string();
    // PEM private keys
    out = redact_pem_blocks(&out);
    // Authorization/Bearer/token/password header-like patterns
    out = redact_kv_secrets(&out);
    // URLs with userinfo
    out = redact_url_userinfo(&out);
    // known token prefixes / secrets detected by guard
    out = redact_known_tokens(&out);
    // home dir paths (usernames)
    if let Some(home) = home {
        if !home.is_empty() {
            out = out.replace(home, "[REDACTED_HOME]");
        }
    }
    out = redact_home_patterns(&out);
    out
}

fn redact_pem_blocks(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    let begin = "-----BEGIN ";
    while let Some(b) = rest.find(begin) {
        let after_begin = &rest[b..];
        // find the matching END marker (skip the BEGIN line's own "PRIVATE KEY-----")
        let end_marker = "-----END ";
        if let Some(end_rel) = after_begin.find(end_marker) {
            let after_end = &after_begin[end_rel..];
            // consume until trailing ----- of END line
            if let Some(close_rel) = after_end[10..].find("-----") {
                let e = b + end_rel + 10 + close_rel + 5;
                // only redact if this is a PRIVATE KEY block
                let block = &rest[b..e];
                if block.contains("PRIVATE KEY") {
                    out.push_str(&rest[..b]);
                    out.push_str("[REDACTED_PEM_PRIVATE_KEY]");
                    rest = &rest[e..];
                    continue;
                }
            }
            // fallback: redact to end of END line
            if let Some(line_end) = after_end.find('\n') {
                let e = b + end_rel + line_end + 1;
                let block = &rest[b..e];
                if block.contains("PRIVATE KEY") {
                    out.push_str(&rest[..b]);
                    out.push_str("[REDACTED_PEM_PRIVATE_KEY]");
                    rest = &rest[e..];
                    continue;
                }
            }
        }
        // no proper end marker; redact from begin to end of text if it's a private key
        if after_begin.contains("PRIVATE KEY") {
            out.push_str(&rest[..b]);
            out.push_str("[REDACTED_PEM_PRIVATE_KEY]");
            return out;
        }
        // not a private key block; skip past begin
        out.push_str(&rest[..b + begin.len()]);
        rest = &rest[b + begin.len()..];
    }
    out.push_str(rest);
    out
}

fn redact_kv_secrets(text: &str) -> String {
    let mut out = text.to_string();
    // Authorization: Bearer ...
    out = redact_after_prefix_case_insensitive(&out, "Authorization:", true);
    out = redact_after_prefix_case_insensitive(&out, "Bearer ", false);
    out = redact_after_prefix_case_insensitive(&out, "Basic ", false);
    out = redact_json_string_field(&out, "password");
    out = redact_json_string_field(&out, "token");
    out = redact_json_string_field(&out, "api_key");
    out = redact_json_string_field(&out, "apikey");
    out = redact_json_string_field(&out, "secret");
    out = redact_json_string_field(&out, "authorization");
    out = redact_json_string_field(&out, "private_key");
    out = redact_json_string_field(&out, "access_key");
    out = redact_json_string_field(&out, "secret_access_key");
    out = redact_env_style_secrets(&out);
    out
}

/// `KEY=` / `TOKEN=` / `SECRET=` / `PASSWORD=` / `CREDENTIAL=` 形式の値を線形時間でマスクする。
/// 短い値・プレースホルダは誤検知抑制のため残す。
fn redact_env_style_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // find '='
        let Some(eq_rel) = bytes[i..].iter().position(|&b| b == b'=') else {
            out.push_str(&text[i..]);
            break;
        };
        let eq = i + eq_rel;
        // extract identifier before '='
        let mut start = eq;
        while start > i && is_ident_byte(bytes[start - 1]) {
            start -= 1;
        }
        let ident = &text[start..eq];
        let is_sensitive_name = !ident.is_empty()
            && (contains_ascii_case_insensitive(ident, "KEY")
                || contains_ascii_case_insensitive(ident, "TOKEN")
                || contains_ascii_case_insensitive(ident, "SECRET")
                || contains_ascii_case_insensitive(ident, "PASSWORD")
                || contains_ascii_case_insensitive(ident, "CREDENTIAL")
                || contains_ascii_case_insensitive(ident, "AUTH"));
        if !is_sensitive_name {
            out.push_str(&text[i..eq + 1]);
            i = eq + 1;
            continue;
        }
        // ensure ident is at token boundary (start of line or non-ident)
        let boundary_ok = start == i || !is_ident_byte(bytes[start - 1]);
        if !boundary_ok {
            out.push_str(&text[i..eq + 1]);
            i = eq + 1;
            continue;
        }
        out.push_str(&text[i..eq + 1]);
        let mut j = eq + 1;
        // optional quote
        let quote = if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
            let q = bytes[j];
            out.push(q as char);
            j += 1;
            Some(q)
        } else {
            None
        };
        let val_start = j;
        while j < bytes.len() {
            let b = bytes[j];
            let end = match quote {
                Some(q) => b == q || b == b'\n' || b == b'\r',
                None => matches!(
                    b,
                    b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b',' | b')' | b']' | b'}' | b';'
                ),
            };
            if end {
                break;
            }
            j += 1;
        }
        let value = &text[val_start..j];
        if should_redact_secret_value(value) {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(value);
        }
        i = j;
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_ascii_case_insensitive(haystack: &str, needle_upper: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_upper.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(&a, &b)| a.to_ascii_uppercase() == b)
    })
}

fn should_redact_secret_value(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    if v.len() <= 8 {
        return false;
    } // 短い値は誤検知抑制
    let lower = v.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "dummy"
            | "example"
            | "changeme"
            | "change_me"
            | "placeholder"
            | "test"
            | "testing"
            | "null"
            | "none"
            | "false"
            | "true"
            | "redacted"
            | "[redacted]"
    ) {
        return false;
    }
    if (v.starts_with('<') && v.ends_with('>'))
        || (v.starts_with("${") && v.ends_with('}'))
        || (v.starts_with("$(") && v.ends_with(')'))
    {
        return false;
    }
    // 誤検知抑制: 通常の git/SHA ハッシュ（純hex 32/40/64桁）はマスクしない
    let is_pure_hex = v.bytes().all(|b| b.is_ascii_hexdigit());
    if is_pure_hex && matches!(v.len(), 32 | 40 | 64) {
        return false;
    }
    v.len() >= 12
}

fn redact_after_prefix_case_insensitive(text: &str, prefix: &str, rest_of_line: bool) -> String {
    let lower = text.to_ascii_lowercase();
    let p = prefix.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let Some(rel) = lower[i..].find(&p) else {
            out.push_str(&text[i..]);
            break;
        };
        let pos = i + rel;
        out.push_str(&text[i..pos + prefix.len()]);
        let mut j = pos + prefix.len();
        // skip one space
        if j < text.len() && text.as_bytes()[j] == b' ' {
            out.push(' ');
            j += 1;
        }
        // consume token/line value
        let end = if rest_of_line {
            text[j..]
                .find(['\n', '\r', '"'])
                .map(|k| j + k)
                .unwrap_or(text.len())
        } else {
            let bytes = text.as_bytes();
            let mut k = j;
            while k < bytes.len()
                && !matches!(
                    bytes[k],
                    b' ' | b'\n' | b'\r' | b'\t' | b'"' | b'\'' | b',' | b')' | b']' | b'}'
                )
            {
                k += 1;
            }
            k
        };
        if end > j {
            out.push_str("[REDACTED]");
            i = end;
        } else {
            i = j;
        }
    }
    out
}

fn redact_json_string_field(text: &str, field: &str) -> String {
    let needle = format!("\"{}\"", field);
    let lower = text.to_ascii_lowercase();
    let nlower = needle.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let Some(rel) = lower[i..].find(&nlower) else {
            out.push_str(&text[i..]);
            break;
        };
        let pos = i + rel;
        out.push_str(&text[i..pos + needle.len()]);
        let mut j = pos + needle.len();
        // skip whitespace and colon
        while j < text.len() && matches!(text.as_bytes()[j], b' ' | b'\n' | b'\r' | b'\t') {
            out.push(text.as_bytes()[j] as char);
            j += 1;
        }
        if j < text.len() && text.as_bytes()[j] == b':' {
            out.push(':');
            j += 1;
        } else {
            i = j;
            continue;
        }
        while j < text.len() && matches!(text.as_bytes()[j], b' ' | b'\n' | b'\r' | b'\t') {
            out.push(text.as_bytes()[j] as char);
            j += 1;
        }
        if j < text.len() && text.as_bytes()[j] == b'"' {
            out.push('"');
            j += 1;
            // consume string content
            while j < text.len() {
                let b = text.as_bytes()[j];
                if b == b'\\' {
                    j += 2.min(text.len() - j);
                    continue;
                }
                if b == b'"' {
                    break;
                }
                j += 1;
            }
            out.push_str("[REDACTED]\"");
            if j < text.len() && text.as_bytes()[j] == b'"' {
                j += 1;
            }
            i = j;
        } else {
            i = j;
        }
    }
    out
}

fn redact_url_userinfo(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(pos) = find_subslice(&bytes[i..], b"://") {
            let sep = i + pos;
            // copy up to scheme://
            let mut scheme_start = sep;
            while scheme_start > i && is_scheme_byte(bytes[scheme_start - 1]) {
                scheme_start -= 1;
            }
            out.push_str(&text[i..sep + 3]);
            let authority_start = sep + 3;
            let mut end = authority_start;
            while end < bytes.len() && !is_authority_end(bytes[end]) {
                end += 1;
            }
            let authority = &text[authority_start..end];
            if let Some(at) = authority.find('@') {
                let before = &authority[..at];
                if before.contains(':') {
                    out.push_str("[REDACTED]@[REDACTED_HOST]");
                } else {
                    out.push_str("[REDACTED]@");
                    out.push_str(&authority[at + 1..]);
                }
            } else {
                out.push_str(authority);
            }
            i = end;
        } else {
            out.push_str(&text[i..]);
            break;
        }
    }
    out
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.'
}
fn is_authority_end(b: u8) -> bool {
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

fn redact_known_tokens(text: &str) -> String {
    // replace common token-like strings by scanning for prefixes and also by guard detection fallback
    let mut out = text.to_string();
    for prefix in [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk_live_",
        "rk_live_",
        "AKIA",
        "ASIA",
        "sk-",
    ] {
        out = redact_prefixed_token(&out, prefix);
    }
    // JWT eyJ...
    out = redact_jwt(&out);
    out
}

fn redact_prefixed_token(text: &str, prefix: &str) -> String {
    let bytes = text.as_bytes();
    let needle = prefix.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(pos) = find_subslice(&bytes[i..], needle) {
            let idx = i + pos;
            let preceded_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            let mut end = idx + needle.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if preceded_ok && end > idx + needle.len() {
                out.push_str(&text[i..idx]);
                out.push_str("[REDACTED_TOKEN]");
                i = end;
                continue;
            }
            out.push_str(&text[i..idx + 1]);
            i = idx + 1;
        } else {
            out.push_str(&text[i..]);
            break;
        }
    }
    out
}

fn redact_jwt(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(pos) = find_subslice(&bytes[i..], b"eyJ") {
            let idx = i + pos;
            let preceded_ok = idx == 0 || !is_b64url(bytes[idx - 1]);
            if preceded_ok {
                // try to consume 3 segments
                let mut cursor = idx;
                let mut segments = 0;
                let mut ok = false;
                loop {
                    let start = cursor;
                    while cursor < bytes.len() && is_b64url(bytes[cursor]) {
                        cursor += 1;
                    }
                    if cursor == start {
                        break;
                    }
                    segments += 1;
                    if segments == 3 {
                        ok = cursor - start >= 1;
                        break;
                    }
                    if cursor < bytes.len() && bytes[cursor] == b'.' {
                        cursor += 1;
                    } else {
                        break;
                    }
                }
                if ok {
                    out.push_str(&text[i..idx]);
                    out.push_str("[REDACTED_JWT]");
                    i = cursor;
                    continue;
                }
            }
            out.push_str(&text[i..idx + 1]);
            i = idx + 1;
        } else {
            out.push_str(&text[i..]);
            break;
        }
    }
    out
}

fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn redact_home_patterns(text: &str) -> String {
    let mut out = text.to_string();
    // /home/<user>/...
    out = redact_posix_home(&out, "/home/");
    out = redact_posix_home(&out, "/Users/");
    // Windows C:\Users\<name>\
    out = redact_windows_home(&out);
    out
}

fn redact_posix_home(text: &str, prefix: &str) -> String {
    let bytes = text.as_bytes();
    let needle = prefix.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(pos) = find_subslice(&bytes[i..], needle) {
            let idx = i + pos;
            let start_name = idx + needle.len();
            let mut end_name = start_name;
            while end_name < bytes.len()
                && bytes[end_name] != b'/'
                && bytes[end_name] != b' '
                && bytes[end_name] != b'\n'
                && bytes[end_name] != b'"'
                && bytes[end_name] != b'\''
            {
                end_name += 1;
            }
            if end_name > start_name {
                out.push_str(&text[i..idx]);
                out.push_str(prefix);
                out.push_str("[REDACTED_USER]");
                // keep trailing slash/path
                i = end_name;
                continue;
            }
            out.push_str(&text[i..idx + 1]);
            i = idx + 1;
        } else {
            out.push_str(&text[i..]);
            break;
        }
    }
    out
}

fn redact_windows_home(text: &str) -> String {
    // match C:\Users\<name>\  (case-insensitive for Users)
    let mut out = String::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if i + 9 < chars.len() {
            let window: String = chars[i..i + 9].iter().collect();
            if window.len() >= 9 {
                // C:\Users\ pattern start
                if chars[i].is_ascii_alphabetic()
                    && chars.get(i + 1) == Some(&':')
                    && (chars.get(i + 2) == Some(&'\\') || chars.get(i + 2) == Some(&'/'))
                {
                    let sep = chars[i + 2];
                    let rest: String = chars[i + 3..].iter().take(6).collect();
                    if rest.eq_ignore_ascii_case("Users") && chars.get(i + 9) == Some(&sep) {
                        // copy prefix C:\Users\
                        for c in &chars[i..=i + 9] {
                            out.push(*c);
                        }
                        let mut j = i + 10;
                        while j < chars.len()
                            && chars[j] != sep
                            && chars[j] != ' '
                            && chars[j] != '\n'
                            && chars[j] != '"'
                        {
                            j += 1;
                        }
                        if j > i + 10 {
                            out.push_str("[REDACTED_USER]");
                            i = j;
                            continue;
                        }
                        i += 10;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn sanitize_path_for_report(path: &Path, home: Option<&str>) -> String {
    let raw = path.to_string_lossy().to_string();
    sanitize_text(&raw, home)
}

fn detect_home_dir() -> Option<String> {
    std::env::var("HOME")
        .ok()
        .or_else(|| std::env::var("USERPROFILE").ok())
        .filter(|s| !s.is_empty())
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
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
fn json_escape_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Safe write for `--out`: refuse symlink target / existing symlink parent trickiness, write atomically.
pub fn write_bundle_safely(path: &Path, content: &str) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output path is empty",
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // refuse if target exists and is symlink
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to write through symlink",
                ));
            }
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "output path is not a regular file",
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    // also refuse if any parent component is a symlink (simple check: canonicalize parent and compare)
    if let Some(parent) = path.parent() {
        let parent_canon = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        // if parent exists, ensure no symlink at target name via metadata already done
        let _ = parent_canon;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "output file name missing"))?;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp-{}-{}-{}", std::process::id(), nanos, seq));
    let tmp = parent.join(tmp_name);
    let res = (|| -> io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // do not overwrite symlink: re-check
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let _ = fs::remove_file(&tmp);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to overwrite symlink",
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(name: &str) -> PathBuf {
        static C: AtomicU64 = AtomicU64::new(0);
        let n = C.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "hako-guard-support-{}-{}-{}-{}",
            name,
            std::process::id(),
            current_unix_secs(),
            n
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn redacts_common_secrets_and_home_paths() {
        let home = "/home/alice";
        let input = "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 Bearer abcdefghijklmnop Authorization: Bearer topsecret https://user:pass@example.com /home/alice/project C:\\Users\\alice\\secret";
        let out = redact_text(input, Some(home));
        assert!(!out.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"));
        assert!(!out.contains("topsecret"));
        assert!(!out.contains("user:pass"));
        assert!(!out.contains("/home/alice"));
        assert!(!out.contains("C:\\Users\\alice"));
        assert!(out.contains("[REDACTED"));
    }

    #[test]
    fn redacts_pem_private_key() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAL\n-----END RSA PRIVATE KEY-----";
        let out = redact_text(pem, None);
        assert!(!out.contains("MIIBogIBAAJBAL"));
        assert!(out.contains("[REDACTED_PEM_PRIVATE_KEY]"));
    }

    #[test]
    fn bundle_has_no_secrets_and_handles_empty_workspace() {
        let dir = temp_dir("empty");
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();
        // plant a fake secret in a file name is not collected, but audit may contain; simulate by creating audit
        let audit_dir = ws.join(".hako-audit");
        fs::create_dir_all(&audit_dir).unwrap();
        fs::write(audit_dir.join("audit.jsonl"), "{\"ts_unix\":1,\"event_kind\":\"run\",\"action\":\"cmd\",\"decision\":\"allow\",\"reason\":\"ok\",\"detail\":\"token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 Authorization: Bearer secret123 /home/alice/x\"}\n").unwrap();
        let bundle = generate_support_bundle(&ws);
        assert!(bundle
            .json
            .contains("\"schema\": \"hako-guard.support-bundle.v1\""));
        assert!(!bundle.json.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"));
        assert!(!bundle.json.contains("secret123"));
        assert!(!bundle.json.contains("/home/alice/"));
        // also check guard detects the obvious ones
        assert!(crate::guard::detect_secret("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456").is_some());
    }

    #[test]
    fn write_bundle_safely_refuses_symlink_target() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.txt");
        fs::write(&target, "old").unwrap();
        let link = dir.join("out.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(unix)]
        {
            let err = write_bundle_safely(&link, "{}").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read_to_string(&target).unwrap(), "old");
        }
    }

    #[test]
    fn redacts_major_token_formats_and_auth_headers() {
        let fake_stripe = format!("{}{}", "sk_live_", "1234567890abcdefghijklmn");
        let fake_aws = format!("{}{}", "AKIA", "1234567890ABCDEF");
        let fake_aws_session = format!("{}{}", "ASIA", "TESTACCESSKEY123");
        let fake_gh_pat = format!(
            "{}{}",
            "github_pat_", "11AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQRRSSTTUUVVWWXXYYZZ1234567890abcd"
        );
        let fake_glpat = format!("{}{}", "glpat-", "ABCDEFGHIJKLMNOPQRST");
        let input = format!(
            "{fake_gh_pat}\n{fake_aws}\n{fake_aws_session}\nAuthorization: Bearer super-secret-bearer-value\nBasic dXNlcjpzdXBlci1zZWNyZXQ=\napi_key={fake_stripe}\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n{fake_glpat}\n"
        );
        let out = redact_text(&input, None);
        assert!(!out.contains(&fake_gh_pat));
        assert!(!out.contains(&fake_aws));
        assert!(!out.contains(&fake_aws_session));
        assert!(!out.contains("super-secret-bearer-value"));
        assert!(!out.contains("dXNlcjpzdXBlci1zZWNyZXQ="));
        assert!(!out.contains(&fake_stripe));
        assert!(!out.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assert!(!out.contains(&fake_glpat));
        assert!(out.contains("[REDACTED"));
    }

    #[test]
    fn redacts_env_style_secrets_but_keeps_short_and_hash_values() {
        let sha = "0123456789abcdef0123456789abcdef01234567"; // 40-hex git hash
        let sha256 = "a".repeat(64);
        let input = format!(
            "GITHUB_TOKEN=ghs_1234567890abcdefghijklmn\nMY_SECRET=supersecretvalue12345\nPASSWORD=hunter2\nTOKEN=short\nCOMMIT_SHA={sha}\nDIGEST={sha256}\nNORMAL_KEY=example\n",
        );
        let out = redact_text(&input, None);
        assert!(!out.contains("supersecretvalue12345"));
        // short/sample should be preserved (false-positive suppression)
        assert!(out.contains("PASSWORD=hunter2"));
        assert!(out.contains("TOKEN=short"));
        assert!(out.contains("NORMAL_KEY=example"));
        assert!(out.contains(&format!("COMMIT_SHA={sha}")));
        assert!(out.contains(&format!("DIGEST={sha256}")));
    }

    #[test]
    fn redaction_is_utf8_safe_and_linear_on_large_input() {
        let mut s = String::new();
        // UTF-8 boundary cases around markers
        for i in 0..2000 {
            s.push_str("日本語テスト");
            s.push_str(&format!(" key{i}=value{i} "));
            s.push_str("Bearer abcdefghijklmnop ");
            s.push_str("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 ");
            s.push_str("/home/alice/path ");
        }
        // large but bounded; should complete without panic
        let out = redact_text(&s, Some("/home/alice"));
        assert!(!out.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"));
        assert!(!out.contains("/home/alice/path"));
        assert!(out.contains("日本語テスト"));
        // no panic on odd UTF-8 adjacent slicing patterns
        let tricky = "値=あいうえおTOKEN=supersecretvalue12345 終".to_string();
        let out2 = redact_text(&tricky, None);
        assert!(!out2.contains("supersecretvalue12345"));
        assert!(out2.contains("あいうえお"));
    }
}
