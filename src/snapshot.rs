use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const SNAPSHOT_DIR_NAME: &str = ".hako-snapshots";
const MANIFEST_SUFFIX: &str = ".manifest";

/// Compute SHA-256 hex digest (FIPS 180-4) using pure Rust std only.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let k: [u32; 64] = [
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

    let mut i = 0usize;
    while i < msg.len() {
        let mut w = [0u32; 64];
        let mut j = 0usize;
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
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[j])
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
    let mut idx = 0usize;
    for v in h {
        let bytes = v.to_be_bytes();
        out[idx] = bytes[0];
        out[idx + 1] = bytes[1];
        out[idx + 2] = bytes[2];
        out[idx + 3] = bytes[3];
        idx += 4;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: String,
    pub path: PathBuf,
    pub file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub added: Vec<PathBuf>,
    pub modified: Vec<PathBuf>,
    pub deleted: Vec<PathBuf>,
}

impl SnapshotDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }

    pub fn changed(&self) -> &[PathBuf] {
        &self.modified
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub version: u32,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyIssue {
    pub kind: String,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub snapshot_id: String,
    pub legacy: bool,
    pub ok: bool,
    pub issues: Vec<VerifyIssue>,
}

fn manifest_path_for_snapshot_dir(snapshot_dir: &Path) -> PathBuf {
    let name = snapshot_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot");
    snapshot_dir
        .parent()
        .unwrap_or(snapshot_dir)
        .join(format!("{}{}", name, MANIFEST_SUFFIX))
}

fn escape_manifest_path(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '%' => o.push_str("%25"),
            '\n' => o.push_str("%0A"),
            '\r' => o.push_str("%0D"),
            '\\' => o.push_str("%5C"),
            _ => o.push(c),
        }
    }
    o
}

fn unescape_manifest_path(s: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let h1 = chars.next().ok_or("bad escape")?;
            let h2 = chars.next().ok_or("bad escape")?;
            let hex = format!("{}{}", h1, h2);
            let b = u8::from_str_radix(&hex, 16).map_err(|_| "bad escape")?;
            out.push(b as char);
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn encode_manifest(manifest: &SnapshotManifest) -> String {
    let mut out = String::new();
    out.push_str("HAKO-SNAPSHOT-MANIFEST-V1\n");
    for e in &manifest.entries {
        out.push_str(&e.sha256);
        out.push(' ');
        out.push_str(&e.size.to_string());
        out.push(' ');
        out.push_str(&escape_manifest_path(&e.path));
        out.push('\n');
    }
    out
}

fn parse_manifest(text: &str) -> Result<SnapshotManifest, String> {
    let mut lines = text.lines();
    let head = lines.next().ok_or("empty manifest")?;
    if head.trim() != "HAKO-SNAPSHOT-MANIFEST-V1" {
        return Err("unsupported manifest format".to_string());
    }
    let mut entries = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let sha = parts.next().ok_or("bad manifest line")?;
        let size_s = parts.next().ok_or("bad manifest line")?;
        let path_s = parts.next().ok_or("bad manifest line")?;
        let size: u64 = size_s.parse().map_err(|_| "bad size")?;
        let path = unescape_manifest_path(path_s)?;
        entries.push(ManifestEntry {
            path,
            size,
            sha256: sha.to_string(),
        });
    }
    Ok(SnapshotManifest {
        version: 1,
        entries,
    })
}

fn write_manifest_for_snapshot(snapshot_dir: &Path) -> io::Result<()> {
    let files = collect_files(snapshot_dir)?;
    let mut entries = Vec::new();
    for (rel, abs) in files {
        let meta = fs::symlink_metadata(&abs)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let bytes = fs::read(&abs)?;
        let sha = sha256_hex(&bytes);
        let path = rel.to_string_lossy().to_string();
        entries.push(ManifestEntry {
            path,
            size: bytes.len() as u64,
            sha256: sha,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = SnapshotManifest {
        version: 1,
        entries,
    };
    let target = manifest_path_for_snapshot_dir(snapshot_dir);
    let tmp = target.with_file_name(format!(
        ".{}.tmp-{}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("manifest"),
        unique_suffix()
    ));
    fs::write(&tmp, encode_manifest(&manifest))?;
    fs::rename(&tmp, &target)?;
    Ok(())
}

fn read_manifest_for_snapshot(snapshot_dir: &Path) -> io::Result<Option<SnapshotManifest>> {
    let path = manifest_path_for_snapshot_dir(snapshot_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "manifest is not a regular file",
        ));
    }
    let text = fs::read_to_string(&path)?;
    let manifest =
        parse_manifest(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(manifest))
}

/// スナップショットの整合性を検証する。マニフェスト未付与（レガシー）は legacy=true で返す。
pub fn verify_snapshot(snapshot_dir: &Path) -> io::Result<VerifyReport> {
    validate_directory_leaf(snapshot_dir, "スナップショット")?;
    let id = snapshot_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot")
        .to_string();
    let manifest = match read_manifest_for_snapshot(snapshot_dir)? {
        Some(m) => m,
        None => {
            return Ok(VerifyReport {
                snapshot_id: id,
                legacy: true,
                ok: true,
                issues: vec![VerifyIssue {
                    kind: "legacy".to_string(),
                    path: String::new(),
                    detail: "manifest not found (legacy snapshot)".to_string(),
                }],
            });
        }
    };

    let mut issues = Vec::new();
    let actual = collect_files(snapshot_dir)?;
    let mut seen: BTreeMap<String, bool> = BTreeMap::new();
    for rel in actual.keys() {
        seen.insert(rel.to_string_lossy().to_string(), false);
    }

    for entry in &manifest.entries {
        let rel = PathBuf::from(&entry.path);
        let abs = snapshot_dir.join(&rel);
        match fs::symlink_metadata(&abs) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    issues.push(VerifyIssue {
                        kind: "symlink".to_string(),
                        path: entry.path.clone(),
                        detail: "symlink is not allowed".to_string(),
                    });
                } else if !meta.is_file() {
                    issues.push(VerifyIssue {
                        kind: "type_mismatch".to_string(),
                        path: entry.path.clone(),
                        detail: "not a regular file".to_string(),
                    });
                } else {
                    let bytes = fs::read(&abs)?;
                    let size = bytes.len() as u64;
                    let sha = sha256_hex(&bytes);
                    if size != entry.size {
                        issues.push(VerifyIssue {
                            kind: "size_mismatch".to_string(),
                            path: entry.path.clone(),
                            detail: format!("expected {} actual {}", entry.size, size),
                        });
                    }
                    if sha != entry.sha256 {
                        issues.push(VerifyIssue {
                            kind: "hash_mismatch".to_string(),
                            path: entry.path.clone(),
                            detail: "sha256 mismatch".to_string(),
                        });
                    }
                }
                seen.insert(entry.path.clone(), true);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                issues.push(VerifyIssue {
                    kind: "missing".to_string(),
                    path: entry.path.clone(),
                    detail: "file missing".to_string(),
                });
            }
            Err(err) => return Err(err),
        }
    }

    for (path, was_seen) in &seen {
        if !*was_seen {
            issues.push(VerifyIssue {
                kind: "extra".to_string(),
                path: path.clone(),
                detail: "file not in manifest".to_string(),
            });
        }
    }

    issues.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(a.path.cmp(&b.path))
            .then(a.detail.cmp(&b.detail))
    });
    Ok(VerifyReport {
        snapshot_id: id,
        legacy: false,
        ok: issues.is_empty(),
        issues,
    })
}

/// 作業フォルダの自動スナップショットを作成する。
pub fn create_snapshot(workspace: &Path, snapshot_root: &Path) -> io::Result<SnapshotRecord> {
    if !workspace.exists() {
        fs::create_dir_all(workspace)?;
    }
    fs::create_dir_all(snapshot_root)?;

    let (id, dest) = allocate_snapshot_dir(snapshot_root)?;
    let file_count = match copy_dir_recursive(workspace, &dest) {
        Ok(count) => count,
        Err(err) => {
            let _ = fs::remove_dir_all(&dest);
            return Err(err);
        }
    };
    if let Err(err) = write_manifest_for_snapshot(&dest) {
        let _ = fs::remove_dir_all(&dest);
        let _ = fs::remove_file(manifest_path_for_snapshot_dir(&dest));
        return Err(err);
    }
    Ok(SnapshotRecord {
        id,
        path: dest,
        file_count,
    })
}

fn allocate_snapshot_dir(snapshot_root: &Path) -> io::Result<(String, PathBuf)> {
    let mut ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    loop {
        let id = format!("snap-{}", ts);
        let dest = snapshot_root.join(&id);
        match fs::create_dir(&dest) {
            Ok(()) => return Ok((id, dest)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                ts = ts.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

/// スナップショットの一覧を新しい順で返す。
pub fn list_snapshots(snapshot_root: &Path) -> io::Result<Vec<SnapshotRecord>> {
    if !snapshot_root.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for entry in fs::read_dir(snapshot_root)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(id) = file_name.to_str() else {
            continue;
        };
        if !id.starts_with("snap-") {
            continue;
        }
        let file_type = entry.file_type()?;
        if !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        let file_count = collect_files(&path)?.len();
        records.push(SnapshotRecord {
            id: id.to_string(),
            path,
            file_count,
        });
    }
    records.sort_by(|a, b| {
        snapshot_timestamp(&b.id)
            .cmp(&snapshot_timestamp(&a.id))
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(records)
}

fn snapshot_timestamp(id: &str) -> u128 {
    id.strip_prefix("snap-")
        .and_then(|rest| rest.parse::<u128>().ok())
        .unwrap_or(0)
}

fn safe_remove_snapshot_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot dir is not a real directory",
        ));
    }
    let manifest = manifest_path_for_snapshot_dir(path);
    match fs::symlink_metadata(&manifest) {
        Ok(m) => {
            if m.is_file() {
                fs::remove_file(&manifest)?;
            } else if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "manifest sidecar is a symlink",
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    fs::remove_dir_all(path)
}

/// 新しい順に max_keep 世代だけ残し、古いスナップショットを削除する。
pub fn prune_snapshots(snapshot_root: &Path, max_keep: usize) -> io::Result<usize> {
    let snapshots = list_snapshots(snapshot_root)?;
    let mut removed = 0usize;
    for record in snapshots.into_iter().skip(max_keep) {
        safe_remove_snapshot_dir(&record.path)?;
        removed += 1;
    }
    Ok(removed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub removed_ids: Vec<String>,
    pub kept_ids: Vec<String>,
    pub freed_bytes: u64,
    pub total_bytes_before: u64,
    pub total_bytes_after: u64,
    pub dry_run: bool,
}

fn dir_size_bytes(path: &Path) -> io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a real directory",
        ));
    }
    let mut total = 0u64;
    for (_rel, abs) in collect_files(path)? {
        let m = fs::symlink_metadata(&abs)?;
        if m.is_file() {
            total = total.saturating_add(m.len());
        }
    }
    let manifest = manifest_path_for_snapshot_dir(path);
    match fs::symlink_metadata(&manifest) {
        Ok(m) if m.is_file() => total = total.saturating_add(m.len()),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    Ok(total)
}

/// 合計バイト数上限で古いスナップショットから削除する。最新 keep_min 世代は保護。
pub fn prune_snapshots_by_bytes(
    snapshot_root: &Path,
    max_bytes: u64,
    keep_min: usize,
    dry_run: bool,
) -> io::Result<PruneReport> {
    let snapshots = list_snapshots(snapshot_root)?; // newest first
    let mut sizes: Vec<(SnapshotRecord, u64)> = Vec::new();
    let mut total: u64 = 0;
    for rec in snapshots {
        let size = dir_size_bytes(&rec.path)?;
        total = total.saturating_add(size);
        sizes.push((rec, size));
    }
    let total_before = total;
    let keep_min = keep_min.min(sizes.len());
    let mut remove_plan: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    if total > max_bytes {
        let mut i = sizes.len();
        while i > 0 && total > max_bytes {
            i -= 1;
            if i < keep_min {
                break;
            }
            remove_plan.insert(i);
            total = total.saturating_sub(sizes[i].1);
        }
    }
    let mut removed_ids = Vec::new();
    let mut kept_ids = Vec::new();
    let mut freed: u64 = 0;
    for (idx, (rec, size)) in sizes.iter().enumerate() {
        if remove_plan.contains(&idx) {
            if !dry_run {
                safe_remove_snapshot_dir(&rec.path)?;
            }
            freed = freed.saturating_add(*size);
            removed_ids.push(rec.id.clone());
        } else {
            kept_ids.push(rec.id.clone());
        }
    }
    Ok(PruneReport {
        removed_ids,
        kept_ids,
        freed_bytes: freed,
        total_bytes_before: total_before,
        total_bytes_after: total_before.saturating_sub(freed),
        dry_run,
    })
}

/// スナップショットと作業フォルダの差分を相対パス順で返す。
pub fn diff_workspace_against_snapshot(
    snapshot_dir: &Path,
    workspace: &Path,
) -> io::Result<SnapshotDiff> {
    validate_directory_leaf(snapshot_dir, "スナップショット")?;
    let snapshot_files = collect_files(snapshot_dir)?;
    let workspace_files = if workspace.exists() {
        collect_files(workspace)?
    } else {
        BTreeMap::new()
    };

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    for (relative, workspace_path) in &workspace_files {
        match snapshot_files.get(relative) {
            Some(snapshot_path) => {
                if !files_equal(snapshot_path, workspace_path)? {
                    modified.push(relative.clone());
                }
            }
            None => added.push(relative.clone()),
        }
    }
    for relative in snapshot_files.keys() {
        if !workspace_files.contains_key(relative) {
            deleted.push(relative.clone());
        }
    }

    sort_relative_paths(&mut added);
    sort_relative_paths(&mut modified);
    sort_relative_paths(&mut deleted);

    Ok(SnapshotDiff {
        added,
        modified,
        deleted,
    })
}

/// スナップショットから作業フォルダを丸ごと復元する（1 ボタン Undo）。
///
/// 復元内容は兄弟の一時フォルダへ組み立ててから差し替える。差し替えに失敗した場合は
/// 元の作業フォルダへ巻き戻す。作業フォルダ内の `.hako-snapshots` は保持する。
pub fn restore_snapshot(snapshot_dir: &Path, workspace: &Path) -> io::Result<usize> {
    validate_directory_leaf(snapshot_dir, "スナップショット")?;
    if workspace.as_os_str().is_empty() || workspace.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "復元先の作業フォルダを指定してください",
        ));
    }
    let parent = workspace
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let suffix = unique_suffix();
    let staging = parent.join(format!(".hako-restore-{}", suffix));
    let backup = parent.join(format!(".hako-backup-{}", suffix));
    fs::create_dir_all(&staging)?;

    let file_count = match copy_dir_recursive(snapshot_dir, &staging) {
        Ok(count) => count,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(err);
        }
    };

    let workspace_exists = fs::symlink_metadata(workspace).is_ok();
    if workspace_exists {
        if let Err(err) = fs::rename(workspace, &backup) {
            let _ = fs::remove_dir_all(&staging);
            return Err(err);
        }
        if let Err(err) = fs::rename(&staging, workspace) {
            let _ = fs::rename(&backup, workspace);
            let _ = fs::remove_dir_all(&staging);
            return Err(err);
        }
        let old_snapshots = backup.join(SNAPSHOT_DIR_NAME);
        let preserve_snapshots = fs::symlink_metadata(&old_snapshots)
            .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
            .unwrap_or(false);
        if preserve_snapshots {
            if let Err(err) = fs::rename(&old_snapshots, workspace.join(SNAPSHOT_DIR_NAME)) {
                let _ = fs::rename(workspace, &staging);
                let _ = fs::rename(&backup, workspace);
                let _ = fs::remove_dir_all(&staging);
                return Err(err);
            }
        }
        let _ = remove_entry(&backup);
    } else if let Err(err) = fs::rename(&staging, workspace) {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    Ok(file_count)
}

fn validate_directory_leaf(path: &Path, label: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}が見つかりません", label),
            )
        } else {
            err
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{}はシンボリックリンクではないフォルダである必要があります",
                label
            ),
        ));
    }
    Ok(())
}

fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}-{}", std::process::id(), nanos, seq)
}

fn collect_files(root: &Path) -> io::Result<BTreeMap<PathBuf, PathBuf>> {
    let mut files = BTreeMap::new();
    if !root.exists() {
        return Ok(files);
    }
    collect_files_recursive(root, Path::new(""), &mut files)?;
    Ok(files)
}

fn collect_files_recursive(
    root: &Path,
    relative: &Path,
    files: &mut BTreeMap<PathBuf, PathBuf>,
) -> io::Result<()> {
    let dir = root.join(relative);
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if file_name == OsStr::new(SNAPSHOT_DIR_NAME) {
            continue;
        }
        let entry_relative = relative.join(&file_name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_files_recursive(root, &entry_relative, files)?;
        } else if file_type.is_file() {
            files.insert(entry_relative, entry.path());
        }
    }
    Ok(())
}

fn files_equal(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(fs::read(a)? == fs::read(b)?)
}

fn sort_relative_paths(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<usize> {
    let mut count = 0usize;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if file_name == OsStr::new(SNAPSHOT_DIR_NAME) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&file_name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            fs::create_dir_all(&dst_path)?;
            count += copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
            count += 1;
        }
    }
    Ok(count)
}

fn remove_entry(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(path)
    } else {
        fs::remove_dir_all(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempLayout {
        base: PathBuf,
    }

    impl TempLayout {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "hako-guard-snap-test-{}-{}",
                std::process::id(),
                id
            ));
            fs::create_dir_all(&base).expect("create temp base");
            Self { base }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.base.join(name)
        }
    }

    impl Drop for TempLayout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn create_workspace_with_files(layout: &TempLayout, name: &str) -> PathBuf {
        let ws = layout.path(name);
        fs::create_dir_all(ws.join("sub")).unwrap();
        ws
    }

    #[test]
    fn snapshot_and_restore_roundtrip() {
        let layout = TempLayout::new();
        let ws = create_workspace_with_files(&layout, "ws");
        let snaps = layout.path("snaps");
        fs::write(ws.join("a.txt"), "before").unwrap();
        fs::write(ws.join("sub/b.txt"), "nested").unwrap();

        let rec = create_snapshot(&ws, &snaps).unwrap();
        assert_eq!(rec.file_count, 2);

        fs::write(ws.join("a.txt"), "corrupted").unwrap();
        fs::write(ws.join("extra.txt"), "unwanted").unwrap();

        let restored = restore_snapshot(&rec.path, &ws).unwrap();
        assert_eq!(restored, 2);
        assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "before");
        assert!(!ws.join("extra.txt").exists());
    }

    #[test]
    fn diff_reports_added_modified_deleted_in_sorted_order() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "before").unwrap();
        fs::write(ws.join("b.txt"), "same").unwrap();
        fs::write(ws.join("c.txt"), "deleted").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();

        fs::write(ws.join("a.txt"), "after").unwrap();
        fs::remove_file(ws.join("c.txt")).unwrap();
        fs::write(ws.join("z.txt"), "new").unwrap();
        fs::create_dir_all(ws.join("dir")).unwrap();
        fs::write(ws.join("dir/m.txt"), "new nested").unwrap();

        let diff = diff_workspace_against_snapshot(&rec.path, &ws).unwrap();
        assert_eq!(
            diff.added,
            vec![PathBuf::from("dir/m.txt"), PathBuf::from("z.txt")]
        );
        assert_eq!(diff.modified, vec![PathBuf::from("a.txt")]);
        assert_eq!(diff.deleted, vec![PathBuf::from("c.txt")]);
        assert!(!diff.is_empty());
    }

    #[test]
    fn diff_handles_empty_workspace_and_empty_snapshot() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("one.txt"), "1").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();

        fs::remove_file(ws.join("one.txt")).unwrap();
        let diff = diff_workspace_against_snapshot(&rec.path, &ws).unwrap();
        assert!(diff.added.is_empty());
        assert!(diff.modified.is_empty());
        assert_eq!(diff.deleted, vec![PathBuf::from("one.txt")]);

        fs::write(ws.join("two.txt"), "2").unwrap();
        let empty_snap = layout.path("empty-snap");
        fs::create_dir_all(&empty_snap).unwrap();
        let diff = diff_workspace_against_snapshot(&empty_snap, &ws).unwrap();
        assert_eq!(diff.added, vec![PathBuf::from("two.txt")]);
        assert!(diff.modified.is_empty());
        assert!(diff.deleted.is_empty());
    }

    #[test]
    fn diff_ignores_snapshot_directory_and_missing_workspace() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("note.txt"), "hello").unwrap();
        let snaps = ws.join(SNAPSHOT_DIR_NAME);
        let rec = create_snapshot(&ws, &snaps).unwrap();
        assert_eq!(rec.file_count, 1);

        let diff = diff_workspace_against_snapshot(&rec.path, &ws).unwrap();
        assert!(diff.is_empty());

        let missing_ws = layout.path("missing");
        let diff = diff_workspace_against_snapshot(&rec.path, &missing_ws).unwrap();
        assert_eq!(diff.deleted, vec![PathBuf::from("note.txt")]);
    }

    #[test]
    fn diff_returns_error_for_missing_snapshot() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        fs::create_dir_all(&ws).unwrap();
        let err = diff_workspace_against_snapshot(&layout.path("absent"), &ws).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn list_snapshots_returns_newest_first_and_ignores_other_entries() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "0").unwrap();

        let first = create_snapshot(&ws, &snaps).unwrap();
        let second = create_snapshot(&ws, &snaps).unwrap();
        let third = create_snapshot(&ws, &snaps).unwrap();
        fs::write(snaps.join("notes.txt"), "ignore me").unwrap();
        fs::create_dir_all(snaps.join("other-dir")).unwrap();

        let listed = list_snapshots(&snaps).unwrap();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].id, third.id);
        assert_eq!(listed[1].id, second.id);
        assert_eq!(listed[2].id, first.id);
        assert!(listed.iter().all(|rec| rec.file_count == 1));
    }

    #[test]
    fn list_snapshots_on_missing_root_is_empty() {
        let layout = TempLayout::new();
        let listed = list_snapshots(&layout.path("does-not-exist")).unwrap();
        assert!(listed.is_empty());
    }

    #[test]
    fn prune_snapshots_keeps_newest_generations() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "x").unwrap();

        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(create_snapshot(&ws, &snaps).unwrap().id);
        }

        let removed = prune_snapshots(&snaps, 2).unwrap();
        assert_eq!(removed, 3);
        let remaining: Vec<String> = list_snapshots(&snaps)
            .unwrap()
            .into_iter()
            .map(|rec| rec.id)
            .collect();
        assert_eq!(remaining, vec![ids[4].clone(), ids[3].clone()]);
        assert!(!snaps.join(&ids[0]).exists());
        assert!(snaps.join(&ids[4]).exists());

        assert_eq!(prune_snapshots(&snaps, 0).unwrap(), 2);
        assert!(list_snapshots(&snaps).unwrap().is_empty());
    }

    #[test]
    fn prune_snapshots_noop_when_under_limit() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "x").unwrap();
        create_snapshot(&ws, &snaps).unwrap();

        assert_eq!(prune_snapshots(&snaps, 10).unwrap(), 0);
        assert_eq!(list_snapshots(&snaps).unwrap().len(), 1);
    }

    #[test]
    fn restore_into_missing_workspace_and_empty_snapshot() {
        let layout = TempLayout::new();
        let empty_snap = layout.path("empty-snap");
        fs::create_dir_all(&empty_snap).unwrap();
        let ws = layout.path("new-ws");

        let restored = restore_snapshot(&empty_snap, &ws).unwrap();
        assert_eq!(restored, 0);
        assert!(ws.is_dir());
        assert_eq!(fs::read_dir(&ws).unwrap().count(), 0);
    }

    #[test]
    fn restore_preserves_snapshot_history_inside_workspace() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "original").unwrap();
        let snaps = ws.join(SNAPSHOT_DIR_NAME);
        let rec = create_snapshot(&ws, &snaps).unwrap();

        fs::write(ws.join("a.txt"), "changed").unwrap();
        restore_snapshot(&rec.path, &ws).unwrap();

        assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "original");
        assert!(snaps.join(&rec.id).is_dir());
    }

    #[test]
    fn restore_rejects_missing_or_symlinked_snapshot_dir() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        fs::create_dir_all(&ws).unwrap();
        let err = restore_snapshot(&layout.path("missing"), &ws).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = layout.path("target");
            fs::create_dir_all(&target).unwrap();
            let link = layout.path("link");
            symlink(&target, &link).unwrap();
            let err = restore_snapshot(&link, &ws).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_and_restore_do_not_follow_symlinks_outside_workspace() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        let outside = layout.path("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), "outside content").unwrap();
        fs::write(ws.join("real.txt"), "inside").unwrap();
        symlink(&outside, ws.join("link-dir")).unwrap();
        symlink(outside.join("keep.txt"), ws.join("link-file.txt")).unwrap();

        let rec = create_snapshot(&ws, &snaps).unwrap();
        assert_eq!(rec.file_count, 1);
        assert!(!rec.path.join("link-dir").exists());
        assert!(!rec.path.join("link-file.txt").exists());

        fs::write(ws.join("real.txt"), "changed").unwrap();
        let restored = restore_snapshot(&rec.path, &ws).unwrap();
        assert_eq!(restored, 1);
        assert_eq!(fs::read_to_string(ws.join("real.txt")).unwrap(), "inside");
        assert_eq!(
            fs::read_to_string(outside.join("keep.txt")).unwrap(),
            "outside content"
        );
        assert!(fs::symlink_metadata(ws.join("link-dir")).is_err());
        assert!(fs::symlink_metadata(ws.join("link-file.txt")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn restore_skips_symlinks_present_in_snapshot() {
        use std::os::unix::fs::symlink;

        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snap = layout.path("snap");
        let outside = layout.path("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&snap).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "outside secret").unwrap();
        fs::write(snap.join("ok.txt"), "snapshot").unwrap();
        symlink(&outside, snap.join("evil-dir")).unwrap();
        symlink(outside.join("secret.txt"), snap.join("evil-file.txt")).unwrap();

        let restored = restore_snapshot(&snap, &ws).unwrap();
        assert_eq!(restored, 1);
        assert_eq!(fs::read_to_string(ws.join("ok.txt")).unwrap(), "snapshot");
        assert!(fs::symlink_metadata(ws.join("evil-dir")).is_err());
        assert!(fs::symlink_metadata(ws.join("evil-file.txt")).is_err());
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt")).unwrap(),
            "outside secret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_rolls_back_when_copy_fails() {
        use std::os::unix::fs::PermissionsExt;

        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snap = layout.path("snap");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&snap).unwrap();
        fs::write(ws.join("keep.txt"), "original workspace").unwrap();
        fs::write(snap.join("a.txt"), "snapshot").unwrap();
        let unreadable = snap.join("locked.txt");
        fs::write(&unreadable, "locked").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let result = restore_snapshot(&snap, &ws);
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(result.is_err());
        assert_eq!(
            fs::read_to_string(ws.join("keep.txt")).unwrap(),
            "original workspace"
        );
        assert!(!ws.join("a.txt").exists());

        let leftovers: Vec<_> = fs::read_dir(&layout.base)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with(".hako-restore-") || name.starts_with(".hako-backup-")
            })
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn sha256_known_vectors() {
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
    fn verify_detects_tamper_missing_extra_and_legacy() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "hello").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();

        // ok
        let report = verify_snapshot(&rec.path).unwrap();
        assert!(!report.legacy);
        assert!(report.ok);
        assert!(report.issues.is_empty());

        // tamper
        fs::write(rec.path.join("a.txt"), "tampered").unwrap();
        let report = verify_snapshot(&rec.path).unwrap();
        assert!(!report.ok);
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == "hash_mismatch" || i.kind == "size_mismatch"));

        // missing
        fs::remove_file(rec.path.join("a.txt")).unwrap();
        let report = verify_snapshot(&rec.path).unwrap();
        assert!(report.issues.iter().any(|i| i.kind == "missing"));

        // extra
        let ws2 = layout.path("ws2");
        let snaps2 = layout.path("snaps2");
        fs::create_dir_all(&ws2).unwrap();
        fs::write(ws2.join("b.txt"), "ok").unwrap();
        let rec2 = create_snapshot(&ws2, &snaps2).unwrap();
        fs::write(rec2.path.join("extra.txt"), "x").unwrap();
        let report = verify_snapshot(&rec2.path).unwrap();
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == "extra" && i.path == "extra.txt"));

        // legacy (no manifest)
        let legacy = snaps.join("snap-1");
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("old.txt"), "old").unwrap();
        let report = verify_snapshot(&legacy).unwrap();
        assert!(report.legacy);
        assert!(report.ok);
    }

    #[test]
    fn prune_by_bytes_respects_dry_run_and_keep_min() {
        let layout = TempLayout::new();
        let ws = layout.path("wsb");
        let snaps = layout.path("snapsb");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), vec![b'a'; 100]).unwrap();
        let r1 = create_snapshot(&ws, &snaps).unwrap();
        fs::write(ws.join("b.txt"), vec![b'b'; 100]).unwrap();
        let r2 = create_snapshot(&ws, &snaps).unwrap();
        fs::write(ws.join("c.txt"), vec![b'c'; 100]).unwrap();
        let r3 = create_snapshot(&ws, &snaps).unwrap();

        // dry-run should not remove
        let dry = prune_snapshots_by_bytes(&snaps, 0, 1, true).unwrap();
        assert!(dry.dry_run);
        assert!(!dry.removed_ids.is_empty());
        assert!(r1.path.exists());
        assert!(r2.path.exists());
        assert!(r3.path.exists());

        // keep-min protects newest
        let rep = prune_snapshots_by_bytes(&snaps, 0, 2, false).unwrap();
        assert!(rep.removed_ids.contains(&r1.id));
        assert!(!rep.removed_ids.contains(&r2.id));
        assert!(!rep.removed_ids.contains(&r3.id));
        assert!(!r1.path.exists());
        assert!(r2.path.exists());
        assert!(r3.path.exists());
        // manifest sidecar removed too
        assert!(!manifest_path_for_snapshot_dir(&r1.path).exists());
    }
}
