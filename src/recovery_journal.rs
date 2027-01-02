//! クラッシュ耐性のリカバリジャーナル。
//!
//! 操作開始→完了/失敗→リカバリ済みの状態遷移を、チェックサム付き追記ログとして記録する。
//! 途中切れ・破損・不正遷移は fail-closed で検出する。

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// ジャーナルエラー。
#[derive(Debug)]
pub enum RecoveryJournalError {
    Io(io::Error),
    InvalidFormat(String),
    ChecksumMismatch {
        line: usize,
        expected: String,
        actual: String,
    },
    TruncatedTail {
        line: usize,
    },
    InvalidTransition {
        tx_id: String,
        from: Option<RecoveryState>,
        to: RecoveryState,
    },
    DuplicateStart {
        tx_id: String,
    },
    MissingField {
        line: usize,
        field: &'static str,
    },
}

impl fmt::Display for RecoveryJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoveryJournalError::Io(e) => write!(f, "I/Oエラー: {e}"),
            RecoveryJournalError::InvalidFormat(msg) => {
                write!(f, "ジャーナル形式が不正です: {msg}")
            }
            RecoveryJournalError::ChecksumMismatch {
                line,
                expected,
                actual,
            } => write!(
                f,
                "チェックサム不一致（line {line}）: expected={expected} actual={actual}"
            ),
            RecoveryJournalError::TruncatedTail { line } => {
                write!(f, "途中切れ（未完了行）を検出しました（line {line}）")
            }
            RecoveryJournalError::InvalidTransition { tx_id, from, to } => write!(
                f,
                "不正な状態遷移です: tx={tx_id} from={:?} to={:?}",
                from, to
            ),
            RecoveryJournalError::DuplicateStart { tx_id } => {
                write!(f, "開始済みトランザクションの重複開始です: {tx_id}")
            }
            RecoveryJournalError::MissingField { line, field } => {
                write!(f, "必須フィールド欠損（line {line}）: {field}")
            }
        }
    }
}

impl std::error::Error for RecoveryJournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RecoveryJournalError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RecoveryJournalError {
    fn from(value: io::Error) -> Self {
        RecoveryJournalError::Io(value)
    }
}

/// 記録される状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryState {
    Started,
    Completed,
    Failed,
    Recovered,
}

impl RecoveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            RecoveryState::Started => "started",
            RecoveryState::Completed => "completed",
            RecoveryState::Failed => "failed",
            RecoveryState::Recovered => "recovered",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "started" => Some(RecoveryState::Started),
            "completed" => Some(RecoveryState::Completed),
            "failed" => Some(RecoveryState::Failed),
            "recovered" => Some(RecoveryState::Recovered),
            _ => None,
        }
    }
}

/// 1件のジャーナルエントリ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryEntry {
    pub tx_id: String,
    pub seq: u64,
    pub state: RecoveryState,
    pub ts_unix: u64,
    pub detail: String,
    pub checksum: String,
}

/// 再生結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReplay {
    pub entries: Vec<RecoveryEntry>,
    /// 未完了（Started のまま / Failed だが Recovered されていない）tx_id。
    pub pending_tx_ids: Vec<String>,
}

/// 追記型リカバリジャーナル。
#[derive(Debug, Clone)]
pub struct RecoveryJournal {
    path: PathBuf,
}

impl RecoveryJournal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 状態を追記する（チェックサム付き・fsync）。
    pub fn append(
        &self,
        tx_id: &str,
        seq: u64,
        state: RecoveryState,
        detail: &str,
    ) -> Result<RecoveryEntry, RecoveryJournalError> {
        self.append_with_ts(tx_id, seq, state, detail, current_unix_secs())
    }

    /// タイムスタンプ指定で追記（テスト用）。
    pub fn append_with_ts(
        &self,
        tx_id: &str,
        seq: u64,
        state: RecoveryState,
        detail: &str,
        ts_unix: u64,
    ) -> Result<RecoveryEntry, RecoveryJournalError> {
        validate_tx_id(tx_id)?;
        let entry = RecoveryEntry {
            tx_id: tx_id.to_string(),
            seq,
            state,
            ts_unix,
            detail: detail.to_string(),
            checksum: String::new(),
        };
        let payload = canonical_payload(&entry);
        let checksum = sha256_hex(payload.as_bytes());
        let line = canonical_line(&entry, &checksum);

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;

        Ok(RecoveryEntry { checksum, ..entry })
    }

    /// ログを読み取り、チェックサム検証のみ行う（遷移検証なし）。
    pub fn read_entries(&self) -> Result<Vec<RecoveryEntry>, RecoveryJournalError> {
        let content = match fs::read_to_string(&self.path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(RecoveryJournalError::Io(e)),
        };
        parse_entries(&content)
    }

    /// 再生: チェックサム検証 + 状態遷移検証 + 未完了tx抽出。
    pub fn replay(&self) -> Result<RecoveryReplay, RecoveryJournalError> {
        let entries = self.read_entries()?;
        let pending_tx_ids = replay_pending(&entries)?;
        Ok(RecoveryReplay {
            entries,
            pending_tx_ids,
        })
    }

    /// 未完了トランザクションのみ抽出。
    pub fn pending_transactions(&self) -> Result<Vec<String>, RecoveryJournalError> {
        Ok(self.replay()?.pending_tx_ids)
    }

    /// 安全な一時ファイル名生成用パス（同ディレクトリ）。
    pub fn tmp_companion_path(&self, suffix: &str) -> PathBuf {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let name = self
            .path
            .file_name()
            .map(|s| s.to_os_string())
            .unwrap_or_else(|| OsString::from("journal"));
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut os = OsString::from(".");
        os.push(name);
        os.push(format!(".{suffix}-{}-{n}", std::process::id()));
        parent.join(os)
    }
}

fn validate_tx_id(tx_id: &str) -> Result<(), RecoveryJournalError> {
    if tx_id.is_empty() {
        return Err(RecoveryJournalError::InvalidFormat(
            "tx_id が空です".to_string(),
        ));
    }
    if tx_id.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
        return Err(RecoveryJournalError::InvalidFormat(
            "tx_id に不正な制御文字が含まれます".to_string(),
        ));
    }
    Ok(())
}

fn canonical_payload(e: &RecoveryEntry) -> String {
    // checksum計算対象（checksum自身は除外）。キー順固定。
    let mut out = String::new();
    out.push('{');
    push_kv_str(&mut out, "detail", &e.detail, false);
    push_kv_u64(&mut out, "seq", e.seq, true);
    push_kv_str(&mut out, "state", e.state.as_str(), true);
    push_kv_u64(&mut out, "ts_unix", e.ts_unix, true);
    push_kv_str(&mut out, "tx_id", &e.tx_id, true);
    out.push('}');
    out
}

fn canonical_line(e: &RecoveryEntry, checksum: &str) -> String {
    let mut out = String::new();
    out.push('{');
    push_kv_str(&mut out, "checksum", checksum, false);
    push_kv_str(&mut out, "detail", &e.detail, true);
    push_kv_u64(&mut out, "seq", e.seq, true);
    push_kv_str(&mut out, "state", e.state.as_str(), true);
    push_kv_u64(&mut out, "ts_unix", e.ts_unix, true);
    push_kv_str(&mut out, "tx_id", &e.tx_id, true);
    out.push('}');
    out
}

fn push_kv_str(out: &mut String, k: &str, v: &str, comma: bool) {
    if comma {
        out.push(',');
    }
    out.push_str(&json_string(k));
    out.push(':');
    out.push_str(&json_string(v));
}
fn push_kv_u64(out: &mut String, k: &str, v: u64, comma: bool) {
    if comma {
        out.push(',');
    }
    out.push_str(&json_string(k));
    out.push(':');
    out.push_str(&v.to_string());
}

fn parse_entries(content: &str) -> Result<Vec<RecoveryEntry>, RecoveryJournalError> {
    let mut entries = Vec::new();
    for (idx, raw) in content.split('\n').enumerate() {
        let line_no = idx + 1;
        if raw.is_empty() {
            // 最終行の末尾LFによる空要素は許容。それ以外の空行は途中切れ/破損扱い。
            if idx + 1 == content.split('\n').count() {
                break;
            }
            return Err(RecoveryJournalError::InvalidFormat(format!(
                "空行です（line {line_no}）"
            )));
        }
        if raw.ends_with('\r') {
            // tolerate CRLF by trimming for parse, but we don't write it; still parse.
        }
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            return Err(RecoveryJournalError::InvalidFormat(format!(
                "空行です（line {line_no}）"
            )));
        }
        // 途中切れ検出: JSONとして閉じていない
        if !line.ends_with('}') {
            return Err(RecoveryJournalError::TruncatedTail { line: line_no });
        }
        let tx_id = extract_string(line, "tx_id").ok_or(RecoveryJournalError::MissingField {
            line: line_no,
            field: "tx_id",
        })?;
        let seq = extract_u64(line, "seq").ok_or(RecoveryJournalError::MissingField {
            line: line_no,
            field: "seq",
        })?;
        let state_s = extract_string(line, "state").ok_or(RecoveryJournalError::MissingField {
            line: line_no,
            field: "state",
        })?;
        let state = RecoveryState::parse(&state_s).ok_or_else(|| {
            RecoveryJournalError::InvalidFormat(format!("未知のstate（line {line_no}）: {state_s}"))
        })?;
        let ts_unix = extract_u64(line, "ts_unix").ok_or(RecoveryJournalError::MissingField {
            line: line_no,
            field: "ts_unix",
        })?;
        let detail = extract_string(line, "detail").ok_or(RecoveryJournalError::MissingField {
            line: line_no,
            field: "detail",
        })?;
        let checksum =
            extract_string(line, "checksum").ok_or(RecoveryJournalError::MissingField {
                line: line_no,
                field: "checksum",
            })?;

        let entry = RecoveryEntry {
            tx_id,
            seq,
            state,
            ts_unix,
            detail,
            checksum: checksum.clone(),
        };
        let payload = canonical_payload(&entry);
        let actual = sha256_hex(payload.as_bytes());
        if actual != checksum {
            return Err(RecoveryJournalError::ChecksumMismatch {
                line: line_no,
                expected: checksum,
                actual,
            });
        }
        entries.push(entry);
    }
    // 末尾がLFで終わっていない場合は途中切れとして扱う（クラッシュ時の部分書き込み検知）
    if !content.is_empty() && !content.ends_with('\n') {
        // If the last line was parsed as a full JSON object but no newline, treat as truncated tail.
        // (A crash could have left a complete-looking last line without fsync/newline; we fail closed.)
        let last_line_no = content.lines().count();
        return Err(RecoveryJournalError::TruncatedTail { line: last_line_no });
    }
    Ok(entries)
}

fn replay_pending(entries: &[RecoveryEntry]) -> Result<Vec<String>, RecoveryJournalError> {
    use std::collections::BTreeMap;
    let mut states: BTreeMap<String, RecoveryState> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for e in entries {
        let prev = states.get(&e.tx_id).copied();
        match (prev, e.state) {
            (None, RecoveryState::Started) => {
                states.insert(e.tx_id.clone(), RecoveryState::Started);
                order.push(e.tx_id.clone());
            }
            (None, _) => {
                return Err(RecoveryJournalError::InvalidTransition {
                    tx_id: e.tx_id.clone(),
                    from: prev,
                    to: e.state,
                });
            }
            (Some(RecoveryState::Started), RecoveryState::Completed) => {
                states.insert(e.tx_id.clone(), RecoveryState::Completed);
            }
            (Some(RecoveryState::Started), RecoveryState::Failed) => {
                states.insert(e.tx_id.clone(), RecoveryState::Failed);
            }
            (Some(RecoveryState::Failed), RecoveryState::Recovered) => {
                states.insert(e.tx_id.clone(), RecoveryState::Recovered);
            }
            (Some(RecoveryState::Started), RecoveryState::Started) => {
                return Err(RecoveryJournalError::DuplicateStart {
                    tx_id: e.tx_id.clone(),
                });
            }
            (Some(from), to) => {
                return Err(RecoveryJournalError::InvalidTransition {
                    tx_id: e.tx_id.clone(),
                    from: Some(from),
                    to,
                });
            }
        }
    }
    let mut pending = Vec::new();
    for tx in order {
        match states.get(&tx).copied() {
            Some(RecoveryState::Started) | Some(RecoveryState::Failed) => pending.push(tx),
            _ => {}
        }
    }
    Ok(pending)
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

fn extract_string(line: &str, field: &str) -> Option<String> {
    let needle = format!("\"{}\":\"", field);
    let pos = line.find(&needle)?;
    let mut i = pos + needle.len();
    let bytes = line.as_bytes();
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let esc = bytes[i + 1];
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 6 > bytes.len() {
                        return None;
                    }
                    let hex = &line[i + 2..i + 6];
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 6;
                    continue;
                }
                _ => return None,
            }
            i += 2;
            continue;
        }
        if b == b'"' {
            return Some(out);
        }
        let ch = line[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn extract_u64(line: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{}\":", field);
    let pos = line.find(&needle)?;
    let mut i = pos + needle.len();
    let bytes = line.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    line[start..i].parse::<u64>().ok()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// --- minimal SHA-256 (std-only) ---

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut i = 0;
    while i < msg.len() {
        let mut w = [0u32; 64];
        let mut j = 0;
        while j < 16 {
            let off = i + j * 4;
            w[j] = u32::from_be_bytes([msg[off], msg[off + 1], msg[off + 2], msg[off + 3]]);
            j += 1;
        }
        while j < 64 {
            let s0 = w[j - 15].rotate_right(7) ^ w[j - 15].rotate_right(18) ^ (w[j - 15] >> 3);
            let s1 = w[j - 2].rotate_right(17) ^ w[j - 2].rotate_right(19) ^ (w[j - 2] >> 10);
            w[j] = w[j - 16]
                .wrapping_add(s0)
                .wrapping_add(w[j - 7])
                .wrapping_add(s1);
            j += 1;
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        j = 0;
        while j < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[j])
                .wrapping_add(w[j]);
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
            j += 1;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
        i += 64;
    }
    let mut out = [0u8; 32];
    let mut idx = 0;
    for v in h {
        out[idx..idx + 4].copy_from_slice(&v.to_be_bytes());
        idx += 4;
    }
    out
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_path(name: &str) -> PathBuf {
        static C: AtomicU64 = AtomicU64::new(0);
        let n = C.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "hako-recovery-{name}-{}-{n}.log",
            std::process::id()
        ))
    }

    fn cleanup(p: &Path) {
        let _ = fs::remove_file(p);
    }

    #[test]
    fn normal_lifecycle_and_pending_extraction() {
        let p = temp_path("normal");
        cleanup(&p);
        let j = RecoveryJournal::new(&p);
        j.append_with_ts("tx1", 1, RecoveryState::Started, "begin", 100)
            .unwrap();
        j.append_with_ts("tx1", 2, RecoveryState::Completed, "ok", 101)
            .unwrap();
        j.append_with_ts("tx2", 1, RecoveryState::Started, "begin2", 102)
            .unwrap();
        j.append_with_ts("tx2", 2, RecoveryState::Failed, "err", 103)
            .unwrap();
        j.append_with_ts("tx2", 3, RecoveryState::Recovered, "fixed", 104)
            .unwrap();
        j.append_with_ts("tx3", 1, RecoveryState::Started, "inflight", 105)
            .unwrap();

        let replay = j.replay().unwrap();
        assert_eq!(replay.entries.len(), 6);
        assert_eq!(replay.pending_tx_ids, vec!["tx3".to_string()]);
        cleanup(&p);
    }

    #[test]
    fn empty_log_is_ok() {
        let p = temp_path("empty");
        cleanup(&p);
        let j = RecoveryJournal::new(&p);
        let replay = j.replay().unwrap();
        assert!(replay.entries.is_empty());
        assert!(replay.pending_tx_ids.is_empty());
        // missing file also ok
        cleanup(&p);
        let replay2 = j.replay().unwrap();
        assert!(replay2.entries.is_empty());
    }

    #[test]
    fn detects_truncated_tail_fail_closed() {
        let p = temp_path("trunc");
        cleanup(&p);
        let j = RecoveryJournal::new(&p);
        j.append_with_ts("tx1", 1, RecoveryState::Started, "begin", 100)
            .unwrap();
        // simulate crash: partial line without newline
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"checksum\":\"deadbeef\",\"detail\":\"x\"")
            .unwrap();
        f.sync_all().unwrap();
        drop(f);

        let err = j.read_entries().unwrap_err();
        match err {
            RecoveryJournalError::TruncatedTail { .. } => {}
            other => panic!("unexpected: {other:?}"),
        }
        cleanup(&p);
    }

    #[test]
    fn detects_checksum_mismatch() {
        let p = temp_path("cksum");
        cleanup(&p);
        let j = RecoveryJournal::new(&p);
        j.append_with_ts("tx1", 1, RecoveryState::Started, "begin", 100)
            .unwrap();
        // tamper
        let mut s = fs::read_to_string(&p).unwrap();
        s = s.replace("\"detail\":\"begin\"", "\"detail\":\"owned\"");
        fs::write(&p, s).unwrap();

        let err = j.read_entries().unwrap_err();
        match err {
            RecoveryJournalError::ChecksumMismatch { .. } => {}
            other => panic!("unexpected: {other:?}"),
        }
        cleanup(&p);
    }

    #[test]
    fn rejects_invalid_transition_and_duplicate_start() {
        let p = temp_path("invalid");
        cleanup(&p);
        let j = RecoveryJournal::new(&p);
        // completed without start
        j.append_with_ts("tx1", 1, RecoveryState::Completed, "oops", 100)
            .unwrap();
        let err = j.replay().unwrap_err();
        assert!(matches!(
            err,
            RecoveryJournalError::InvalidTransition { .. }
        ));
        cleanup(&p);

        let p2 = temp_path("dup");
        cleanup(&p2);
        let j2 = RecoveryJournal::new(&p2);
        j2.append_with_ts("tx1", 1, RecoveryState::Started, "begin", 100)
            .unwrap();
        j2.append_with_ts("tx1", 2, RecoveryState::Started, "again", 101)
            .unwrap();
        let err2 = j2.replay().unwrap_err();
        assert!(matches!(err2, RecoveryJournalError::DuplicateStart { .. }));
        cleanup(&p2);
    }
}
