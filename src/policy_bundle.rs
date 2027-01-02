//! ポリシー束（rule/budget/audit metadata）の決定論的エクスポートと整合検証。
//!
//! シークレット値は含めず、検出時は fail-closed で拒否する。

use std::fmt;
use std::path::Path;

use crate::config::GuardConfig;
use crate::guard::detect_secret;

/// ポリシーバンドルのスキーマ識別子。
pub const POLICY_BUNDLE_SCHEMA: &str = "hako-guard.policy-bundle.v1";

/// バンドル生成/検証エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBundleError {
    /// 必須フィールド欠損。
    MissingField(&'static str),
    /// シークレット混入を検出（fail-closed）。
    SecretDetected(String),
    /// チェックサム不一致（改ざん検知）。
    ChecksumMismatch { expected: String, actual: String },
    /// スキーマ不一致。
    SchemaMismatch { expected: String, actual: String },
    /// JSON/フォーマット不正。
    InvalidFormat(String),
}

impl fmt::Display for PolicyBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyBundleError::MissingField(k) => write!(f, "必須フィールドが欠損しています: {k}"),
            PolicyBundleError::SecretDetected(k) => {
                write!(f, "シークレット混入を検出したため拒否しました: {k}")
            }
            PolicyBundleError::ChecksumMismatch { expected, actual } => write!(
                f,
                "チェックサムが一致しません（改ざんの可能性）: expected={expected} actual={actual}"
            ),
            PolicyBundleError::SchemaMismatch { expected, actual } => {
                write!(
                    f,
                    "スキーマが一致しません: expected={expected} actual={actual}"
                )
            }
            PolicyBundleError::InvalidFormat(msg) => write!(f, "フォーマットが不正です: {msg}"),
        }
    }
}

impl std::error::Error for PolicyBundleError {}

/// 決定論的にシリアライズされたポリシー束。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBundle {
    /// キー順固定の正規JSON。
    pub canonical_json: String,
    /// SHA-256 hex。
    pub checksum_sha256: String,
}

/// チェックサム付きマニフェスト（検証入力/出力）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyManifest {
    pub schema: String,
    pub checksum_sha256: String,
    pub canonical_json: String,
}

impl PolicyManifest {
    /// 決定論的JSON文字列としてエクスポートする。
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        out.push('{');
        push_json_field(
            &mut out,
            "canonical_json",
            &json_string(&self.canonical_json),
            false,
        );
        push_json_field(
            &mut out,
            "checksum_sha256",
            &json_string(&self.checksum_sha256),
            true,
        );
        push_json_field(&mut out, "schema", &json_string(&self.schema), true);
        out.push('}');
        out
    }

    /// マニフェストJSONをパースする（最小・固定キー想定）。
    pub fn parse(text: &str) -> Result<Self, PolicyBundleError> {
        let schema = extract_json_string_field(text, "schema")
            .ok_or(PolicyBundleError::MissingField("schema"))?;
        let checksum_sha256 = extract_json_string_field(text, "checksum_sha256")
            .ok_or(PolicyBundleError::MissingField("checksum_sha256"))?;
        let canonical_json = extract_json_string_field(text, "canonical_json")
            .ok_or(PolicyBundleError::MissingField("canonical_json"))?;
        Ok(Self {
            schema,
            checksum_sha256,
            canonical_json,
        })
    }
}

/// `GuardConfig` から決定論的ポリシーバンドルを生成する。
///
/// シークレットらしい値を検出した場合は fail-closed でエラーを返す。
pub fn export_policy_bundle(config: &GuardConfig) -> Result<PolicyBundle, PolicyBundleError> {
    export_policy_bundle_with_metadata(
        config,
        PolicyMetadata {
            audit_max_bytes: crate::audit::DEFAULT_MAX_BYTES,
            audit_max_generations: crate::audit::DEFAULT_MAX_GENERATIONS,
            protection_preset: "WorkspaceOnly",
        },
    )
}

/// 監査メタデータ付きで決定論的ポリシーバンドルを生成する。
pub fn export_policy_bundle_with_metadata(
    config: &GuardConfig,
    metadata: PolicyMetadata,
) -> Result<PolicyBundle, PolicyBundleError> {
    validate_no_secrets(config)?;
    let canonical_json = canonical_json(config, &metadata);
    let checksum_sha256 = sha256_hex(canonical_json.as_bytes());
    Ok(PolicyBundle {
        canonical_json,
        checksum_sha256,
    })
}

/// バンドルをチェックサム付きマニフェストへ包む。
pub fn export_manifest(config: &GuardConfig) -> Result<PolicyManifest, PolicyBundleError> {
    let bundle = export_policy_bundle(config)?;
    Ok(PolicyManifest {
        schema: POLICY_BUNDLE_SCHEMA.to_string(),
        checksum_sha256: bundle.checksum_sha256,
        canonical_json: bundle.canonical_json,
    })
}

/// マニフェストを検証する（スキーマ・必須フィールド・チェックサム・シークレット混入）。
pub fn verify_manifest(manifest: &PolicyManifest) -> Result<(), PolicyBundleError> {
    if manifest.schema != POLICY_BUNDLE_SCHEMA {
        return Err(PolicyBundleError::SchemaMismatch {
            expected: POLICY_BUNDLE_SCHEMA.to_string(),
            actual: manifest.schema.clone(),
        });
    }
    verify_required_fields(&manifest.canonical_json)?;
    let actual = sha256_hex(manifest.canonical_json.as_bytes());
    if actual != manifest.checksum_sha256 {
        return Err(PolicyBundleError::ChecksumMismatch {
            expected: manifest.checksum_sha256.clone(),
            actual,
        });
    }
    reject_secrets_in_text("canonical_json", &manifest.canonical_json)?;
    Ok(())
}

/// マニフェストJSON文字列をパースして検証する。
pub fn verify_manifest_json(text: &str) -> Result<PolicyManifest, PolicyBundleError> {
    let manifest = PolicyManifest::parse(text)?;
    verify_manifest(&manifest)?;
    Ok(manifest)
}

/// 付加メタデータ（configに保持しない監査/プリセット情報）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyMetadata {
    pub audit_max_bytes: u64,
    pub audit_max_generations: usize,
    pub protection_preset: &'static str,
}

fn canonical_json(config: &GuardConfig, metadata: &PolicyMetadata) -> String {
    // キー順固定（手書き）で決定論性を保証する。
    let mut out = String::new();
    out.push('{');
    push_json_field(
        &mut out,
        "schema",
        &json_string(POLICY_BUNDLE_SCHEMA),
        false,
    );

    // audit
    let mut audit = String::new();
    audit.push('{');
    push_json_field(
        &mut audit,
        "log_file",
        &json_string(&config.audit_log_file),
        false,
    );
    push_json_field(
        &mut audit,
        "max_bytes",
        &metadata.audit_max_bytes.to_string(),
        true,
    );
    push_json_field(
        &mut audit,
        "max_generations",
        &metadata.audit_max_generations.to_string(),
        true,
    );
    audit.push('}');
    push_json_field(&mut out, "audit", &audit, true);

    // budget
    let mut budget = String::new();
    budget.push('{');
    push_json_field(
        &mut budget,
        "daily_run_limit",
        &config.daily_run_limit.to_string(),
        false,
    );
    push_json_field(
        &mut budget,
        "daily_yen_limit",
        &config.daily_yen_limit.to_string(),
        true,
    );
    push_json_field(
        &mut budget,
        "state_file",
        &json_string(&config.budget_file),
        true,
    );
    budget.push('}');
    push_json_field(&mut out, "budget", &budget, true);

    // guard
    let mut guard = String::new();
    guard.push('{');
    push_json_field(
        &mut guard,
        "estop_file",
        &json_string(&config.estop_file),
        false,
    );
    push_json_field(
        &mut guard,
        "preset",
        &json_string(metadata.protection_preset),
        true,
    );
    // allowlist (workspace boundary) - explicit and deterministic
    let mut allow = String::new();
    allow.push('{');
    push_json_field(&mut allow, "external_send_without_confirm", "false", false);
    push_json_field(&mut allow, "network", "false", true);
    push_json_field(&mut allow, "outside_workspace_read_write", "false", true);
    push_json_field(&mut allow, "secrets_in_write_or_send", "false", true);
    allow.push('}');
    push_json_field(&mut guard, "allow", &allow, true);
    guard.push('}');
    push_json_field(&mut out, "guard", &guard, true);

    // snapshot
    let mut snapshot = String::new();
    snapshot.push('{');
    push_json_field(
        &mut snapshot,
        "dir",
        &json_string(&config.snapshot_dir),
        false,
    );
    push_json_field(
        &mut snapshot,
        "keep_generations",
        &config.snapshot_keep_generations.to_string(),
        true,
    );
    snapshot.push('}');
    push_json_field(&mut out, "snapshot", &snapshot, true);

    // watchdog
    let mut watchdog = String::new();
    watchdog.push('{');
    push_json_field(
        &mut watchdog,
        "timeout_secs",
        &config.watchdog_timeout_secs.to_string(),
        false,
    );
    watchdog.push('}');
    push_json_field(&mut out, "watchdog", &watchdog, true);

    // workspace
    let mut workspace = String::new();
    workspace.push('{');
    push_json_field(
        &mut workspace,
        "path",
        &json_string(&config.workspace_path),
        false,
    );
    workspace.push('}');
    push_json_field(&mut out, "workspace", &workspace, true);

    out.push('}');
    out
}

fn validate_no_secrets(config: &GuardConfig) -> Result<(), PolicyBundleError> {
    let fields = [
        ("workspace_path", config.workspace_path.as_str()),
        ("estop_file", config.estop_file.as_str()),
        ("snapshot_dir", config.snapshot_dir.as_str()),
        ("audit_log_file", config.audit_log_file.as_str()),
        ("budget_file", config.budget_file.as_str()),
    ];
    for (name, value) in fields {
        reject_secrets_in_text(name, value)?;
        // パスらしき値でも制御文字や改行は拒否
        if value.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
            return Err(PolicyBundleError::InvalidFormat(format!(
                "{name} に不正な制御文字が含まれます"
            )));
        }
        // 空は欠損扱い（fail-closed）
        if value.trim().is_empty() {
            return Err(PolicyBundleError::MissingField(match name {
                "workspace_path" => "workspace_path",
                "estop_file" => "estop_file",
                "snapshot_dir" => "snapshot_dir",
                "audit_log_file" => "audit_log_file",
                "budget_file" => "budget_file",
                _ => "unknown",
            }));
        }
    }
    // 数値系の欠損/不正は型で防げるが、ゼロ系は意味的に危険なものだけ弾く
    if config.daily_run_limit == 0 {
        return Err(PolicyBundleError::MissingField("daily_run_limit"));
    }
    if config.daily_yen_limit == 0 {
        return Err(PolicyBundleError::MissingField("daily_yen_limit"));
    }
    if config.snapshot_keep_generations == 0 {
        return Err(PolicyBundleError::MissingField("snapshot_keep_generations"));
    }
    Ok(())
}

fn reject_secrets_in_text(field: &str, text: &str) -> Result<(), PolicyBundleError> {
    if let Some(kind) = detect_secret(text) {
        return Err(PolicyBundleError::SecretDetected(format!("{field}:{kind}")));
    }
    // 代表的なキー名っぽい代入も拒否（値が混ざる事故防止）
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "api_key=",
        "secret=",
        "token=",
        "authorization:",
    ] {
        if lower.contains(marker) {
            return Err(PolicyBundleError::SecretDetected(format!(
                "{field}:marker:{marker}"
            )));
        }
    }
    Ok(())
}

fn verify_required_fields(canonical_json: &str) -> Result<(), PolicyBundleError> {
    for key in [
        "\"schema\"",
        "\"audit\"",
        "\"budget\"",
        "\"guard\"",
        "\"snapshot\"",
        "\"watchdog\"",
        "\"workspace\"",
        "\"daily_run_limit\"",
        "\"daily_yen_limit\"",
        "\"log_file\"",
        "\"max_bytes\"",
        "\"max_generations\"",
        "\"keep_generations\"",
        "\"timeout_secs\"",
        "\"path\"",
    ] {
        if !canonical_json.contains(key) {
            return Err(PolicyBundleError::MissingField(
                "canonical_json.required_field",
            ));
        }
    }
    Ok(())
}

fn push_json_field(out: &mut String, key: &str, value: &str, comma_prefix: bool) {
    if comma_prefix {
        out.push(',');
    }
    out.push_str(&json_string(key));
    out.push(':');
    out.push_str(value);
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
            c if c.is_control() => {
                let code = c as u32;
                out.push_str(&format!("\\u{:04x}", code));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn extract_json_string_field(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{}\"", field);
    let pos = text.find(&needle)?;
    let mut i = pos + needle.len();
    let bytes = text.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b':' {
        return None;
    }
    i += 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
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
                    let hex = &text[i + 2..i + 6];
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    let ch = char::from_u32(code)?;
                    out.push(ch);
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
        let ch = text[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// 正規化パス表示（レポート用、シークレット検査対象外の単純化）。
pub fn normalized_path_display(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

// --- minimal SHA-256 (std-only, deterministic) ---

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
            let s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >> 3);
            let s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >> 10);
            w[j] = w[j - 16]
                .wrapping_add(s0)
                .wrapping_add(w[j - 7])
                .wrapping_add(s1);
            j += 1;
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        j = 0;
        while j < 64 {
            let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[j])
                .wrapping_add(w[j]);
            let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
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

fn rotr(x: u32, n: u32) -> u32 {
    x.rotate_right(n)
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

    fn sample_config() -> GuardConfig {
        GuardConfig::default()
    }

    #[test]
    fn export_is_deterministic_and_verifies() {
        let cfg = sample_config();
        let a = export_manifest(&cfg).expect("export");
        let b = export_manifest(&cfg).expect("export");
        assert_eq!(a.canonical_json, b.canonical_json);
        assert_eq!(a.checksum_sha256, b.checksum_sha256);
        assert_eq!(a.schema, POLICY_BUNDLE_SCHEMA);
        verify_manifest(&a).expect("verify");
        let json = a.to_canonical_json();
        let parsed = verify_manifest_json(&json).expect("roundtrip verify");
        assert_eq!(parsed, a);
    }

    #[test]
    fn detects_tampering_and_checksum_mismatch() {
        let cfg = sample_config();
        let mut m = export_manifest(&cfg).expect("export");
        m.canonical_json = m
            .canonical_json
            .replace("\"daily_run_limit\":20", "\"daily_run_limit\":999");
        let err = verify_manifest(&m).unwrap_err();
        match err {
            PolicyBundleError::ChecksumMismatch { .. } => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_required_field() {
        let cfg = sample_config();
        let mut m = export_manifest(&cfg).expect("export");
        // remove required field but keep checksum consistent with tampered content to hit field check first?
        // verify_manifest checks schema then required fields then checksum.
        m.canonical_json = "{\"schema\":\"hako-guard.policy-bundle.v1\",\"audit\":{}}".to_string();
        m.checksum_sha256 = sha256_hex(m.canonical_json.as_bytes());
        let err = verify_manifest(&m).unwrap_err();
        match err {
            PolicyBundleError::MissingField(_) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn rejects_secret_values_fail_closed() {
        let mut cfg = sample_config();
        cfg.workspace_path = "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456".to_string();
        let err = export_policy_bundle(&cfg).unwrap_err();
        match err {
            PolicyBundleError::SecretDetected(_) => {}
            other => panic!("unexpected: {other:?}"),
        }

        let mut cfg2 = sample_config();
        cfg2.audit_log_file = "AKIA1234567890ABCDEF".to_string();
        let err2 = export_policy_bundle(&cfg2).unwrap_err();
        assert!(matches!(err2, PolicyBundleError::SecretDetected(_)));
    }

    #[test]
    fn rejects_empty_required_config_value() {
        let mut cfg = sample_config();
        cfg.budget_file = "   ".to_string();
        let err = export_policy_bundle(&cfg).unwrap_err();
        assert!(matches!(
            err,
            PolicyBundleError::MissingField("budget_file")
        ));
    }
}
