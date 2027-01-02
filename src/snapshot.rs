//! 作業フォルダのスナップショット作成・一覧・差分・復元。

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const SNAPSHOT_DIR_NAME: &str = ".hako-snapshots";

#[derive(Debug, Clone, PartialEq, Eq)]
/// `SnapshotRecord` 構造体。
pub struct SnapshotRecord {
    pub id: String,
    pub path: PathBuf,
    pub file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `SnapshotDiff` 構造体。
pub struct SnapshotDiff {
    pub added: Vec<PathBuf>,
    pub modified: Vec<PathBuf>,
    pub deleted: Vec<PathBuf>,
}

impl SnapshotDiff {
    /// `is_empty` を処理する。
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }

    /// `changed` を処理する。
    pub fn changed(&self) -> &[PathBuf] {
        &self.modified
    }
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

/// 新しい順に max_keep 世代だけ残し、古いスナップショットを削除する。
pub fn prune_snapshots(snapshot_root: &Path, max_keep: usize) -> io::Result<usize> {
    let snapshots = list_snapshots(snapshot_root)?;
    let mut removed = 0usize;
    for record in snapshots.into_iter().skip(max_keep) {
        fs::remove_dir_all(&record.path)?;
        removed += 1;
    }
    Ok(removed)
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

const PREVIEW_MAX_BYTES: u64 = 256 * 1024;
const PREVIEW_MAX_LINES: usize = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDiffStatus {
    Added,
    Modified,
    Deleted,
    Unchanged,
    Binary,
    TooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiffPreview {
    pub path: PathBuf,
    pub status: FileDiffStatus,
    pub unified: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreFilesResult {
    pub restored: Vec<PathBuf>,
    pub deleted: Vec<PathBuf>,
    pub unchanged: Vec<PathBuf>,
}

/// 指定ファイル（複数可）の差分プレビューを返す。
/// - バイナリ/過大ファイルは安全にスキップして status を返す。
/// - パストラバーサル/絶対パス/保護領域/ワークスペース外シンボリックリンクは拒否する。
pub fn diff_files(
    snapshot_dir: &Path,
    workspace: &Path,
    paths: &[PathBuf],
) -> io::Result<Vec<FileDiffPreview>> {
    validate_directory_leaf(snapshot_dir, "スナップショット")?;
    let normalized = normalize_requested_paths(paths)?;
    let workspace_base = canonical_workspace_base(workspace)?;
    let mut out = Vec::new();
    for rel in normalized {
        ensure_safe_workspace_target(workspace, &workspace_base, &rel, false)?;
        ensure_safe_snapshot_target(snapshot_dir, &rel)?;
        let snap_path = snapshot_dir.join(&rel);
        let ws_path = workspace.join(&rel);
        let snap_meta = symlink_meta_opt(&snap_path)?;
        let ws_meta = symlink_meta_opt(&ws_path)?;
        let preview = diff_one_path(
            &rel,
            snap_meta.as_ref(),
            ws_meta.as_ref(),
            &snap_path,
            &ws_path,
        )?;
        out.push(preview);
    }
    Ok(out)
}

/// 指定ファイルのみをスナップショット状態へ復元する（Selective Restore）。
/// - snapshot にあり workspace にない: 復元（作成）
/// - snapshot にあり workspace にもある（内容差分あり）: 復元（上書き）
/// - snapshot になく workspace にある: 削除（スナップショット状態へ戻す）
/// - どちらにもない: エラー
///
/// dry_run=true の場合は変更せず、実行される操作だけを返す。
pub fn restore_files(
    snapshot_dir: &Path,
    workspace: &Path,
    paths: &[PathBuf],
    dry_run: bool,
) -> io::Result<RestoreFilesResult> {
    validate_directory_leaf(snapshot_dir, "スナップショット")?;
    let normalized = normalize_requested_paths(paths)?;
    let workspace_base = canonical_workspace_base(workspace)?;
    let mut result = RestoreFilesResult::default();

    // validate all targets first (no partial mutation before checks)
    let mut plans: Vec<(PathBuf, FileAction)> = Vec::new();
    for rel in &normalized {
        ensure_safe_workspace_target(workspace, &workspace_base, rel, true)?;
        ensure_safe_snapshot_target(snapshot_dir, rel)?;
        let snap_path = snapshot_dir.join(rel);
        let ws_path = workspace.join(rel);
        let snap_meta = symlink_meta_opt(&snap_path)?;
        let ws_meta = symlink_meta_opt(&ws_path)?;
        let action = plan_file_action(
            rel,
            snap_meta.as_ref(),
            ws_meta.as_ref(),
            &snap_path,
            &ws_path,
        )?;
        plans.push((rel.clone(), action));
    }

    for (rel, action) in plans {
        match action {
            FileAction::Unchanged => result.unchanged.push(rel),
            FileAction::RestoreFile => {
                if !dry_run {
                    restore_one_file(snapshot_dir, workspace, &workspace_base, &rel)?;
                }
                result.restored.push(rel);
            }
            FileAction::DeleteWorkspaceFile => {
                if !dry_run {
                    delete_one_workspace_file(workspace, &workspace_base, &rel)?;
                }
                result.deleted.push(rel);
            }
        }
    }
    sort_relative_paths(&mut result.restored);
    sort_relative_paths(&mut result.deleted);
    sort_relative_paths(&mut result.unchanged);
    Ok(result)
}

#[derive(Debug, Clone, Copy)]
enum FileAction {
    Unchanged,
    RestoreFile,
    DeleteWorkspaceFile,
}

fn plan_file_action(
    rel: &Path,
    snap_meta: Option<&fs::Metadata>,
    ws_meta: Option<&fs::Metadata>,
    snap_path: &Path,
    ws_path: &Path,
) -> io::Result<FileAction> {
    match (snap_meta, ws_meta) {
        (Some(sm), Some(wm)) => {
            if sm.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "スナップショット内の対象がシンボリックリンクです: {}",
                        rel.display()
                    ),
                ));
            }
            if wm.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ワークスペース内の対象がシンボリックリンクです: {}",
                        rel.display()
                    ),
                ));
            }
            if !sm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "スナップショット内の対象が通常ファイルではありません: {}",
                        rel.display()
                    ),
                ));
            }
            if !wm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ワークスペース内の対象が通常ファイルではありません: {}",
                        rel.display()
                    ),
                ));
            }
            if files_equal(snap_path, ws_path)? {
                Ok(FileAction::Unchanged)
            } else {
                Ok(FileAction::RestoreFile)
            }
        }
        (Some(sm), None) => {
            if sm.file_type().is_symlink() || !sm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "スナップショット内の対象が通常ファイルではありません: {}",
                        rel.display()
                    ),
                ));
            }
            Ok(FileAction::RestoreFile)
        }
        (None, Some(wm)) => {
            if wm.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ワークスペース内の対象がシンボリックリンクです: {}",
                        rel.display()
                    ),
                ));
            }
            if !wm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "ワークスペース内の対象が通常ファイルではありません: {}",
                        rel.display()
                    ),
                ));
            }
            // exists only in workspace: delete to restore snapshot state
            Ok(FileAction::DeleteWorkspaceFile)
        }
        (None, None) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "対象ファイルがスナップショットにもワークスペースにも見つかりません: {}",
                rel.display()
            ),
        )),
    }
}

fn diff_one_path(
    rel: &Path,
    snap_meta: Option<&fs::Metadata>,
    ws_meta: Option<&fs::Metadata>,
    snap_path: &Path,
    ws_path: &Path,
) -> io::Result<FileDiffPreview> {
    match (snap_meta, ws_meta) {
        (None, None) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("対象ファイルが見つかりません: {}", rel.display()),
        )),
        (Some(sm), None) => {
            if sm.file_type().is_symlink() || !sm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("対象が通常ファイルではありません: {}", rel.display()),
                ));
            }
            preview_text_diff(rel, FileDiffStatus::Deleted, Some(snap_path), None)
        }
        (None, Some(wm)) => {
            if wm.file_type().is_symlink() || !wm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("対象が通常ファイルではありません: {}", rel.display()),
                ));
            }
            preview_text_diff(rel, FileDiffStatus::Added, None, Some(ws_path))
        }
        (Some(sm), Some(wm)) => {
            if sm.file_type().is_symlink() || wm.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("シンボリックリンクは対象にできません: {}", rel.display()),
                ));
            }
            if !sm.is_file() || !wm.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("対象が通常ファイルではありません: {}", rel.display()),
                ));
            }
            if files_equal(snap_path, ws_path)? {
                return Ok(FileDiffPreview {
                    path: rel.to_path_buf(),
                    status: FileDiffStatus::Unchanged,
                    unified: String::new(),
                });
            }
            preview_text_diff(
                rel,
                FileDiffStatus::Modified,
                Some(snap_path),
                Some(ws_path),
            )
        }
    }
}

fn preview_text_diff(
    rel: &Path,
    status: FileDiffStatus,
    snap_path: Option<&Path>,
    ws_path: Option<&Path>,
) -> io::Result<FileDiffPreview> {
    // size / binary safety
    for p in [snap_path, ws_path].into_iter().flatten() {
        let meta = fs::symlink_metadata(p)?;
        if meta.len() > PREVIEW_MAX_BYTES {
            return Ok(FileDiffPreview {
                path: rel.to_path_buf(),
                status: FileDiffStatus::TooLarge,
                unified: format!(
                    "(skipped: file too large for preview: {} bytes)",
                    meta.len()
                ),
            });
        }
        let bytes = fs::read(p)?;
        if bytes.contains(&0) {
            return Ok(FileDiffPreview {
                path: rel.to_path_buf(),
                status: FileDiffStatus::Binary,
                unified: "(skipped: binary file)".to_string(),
            });
        }
    }
    let old = match snap_path {
        Some(p) => String::from_utf8_lossy(&fs::read(p)?).to_string(),
        None => String::new(),
    };
    let new = match ws_path {
        Some(p) => String::from_utf8_lossy(&fs::read(p)?).to_string(),
        None => String::new(),
    };
    let unified = unified_diff(rel, &old, &new);
    Ok(FileDiffPreview {
        path: rel.to_path_buf(),
        status,
        unified,
    })
}

fn unified_diff(rel: &Path, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut out = String::new();
    out.push_str(&format!("--- a/{}\n", rel.display()));
    out.push_str(&format!("+++ b/{}\n", rel.display()));
    // simple LCS-based line diff
    let lcs = lcs_table(&old_lines, &new_lines);
    let mut ops: Vec<(char, String)> = Vec::new();
    let mut i = old_lines.len();
    let mut j = new_lines.len();
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && old_lines[i - 1] == new_lines[j - 1] {
            ops.push((' ', old_lines[i - 1].to_string()));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || lcs[i][j - 1] >= lcs[i - 1][j]) {
            ops.push(('+', new_lines[j - 1].to_string()));
            j -= 1;
        } else if i > 0 {
            ops.push(('-', old_lines[i - 1].to_string()));
            i -= 1;
        }
    }
    ops.reverse();
    // emit hunks with context=3
    let mut idx = 0usize;
    while idx < ops.len() {
        if ops[idx].0 == ' ' {
            idx += 1;
            continue;
        }
        let start = idx.saturating_sub(3);
        let mut end = idx + 1;
        let mut trailing = 0usize;
        while end < ops.len() && trailing < 3 {
            if ops[end].0 == ' ' {
                trailing += 1;
            } else {
                trailing = 0;
            }
            end += 1;
        }
        // include trailing context
        let hunk = &ops[start..end];
        let (old_start, old_count, new_start, new_count) = hunk_counts(&ops, start, end);
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start, old_count, new_start, new_count
        ));
        let mut lines_emitted = 0usize;
        for (tag, line) in hunk {
            out.push(*tag);
            out.push_str(line);
            out.push('\n');
            lines_emitted += 1;
            if lines_emitted >= PREVIEW_MAX_LINES {
                out.push_str("... (preview truncated)\n");
                return out;
            }
        }
        idx = end;
    }
    out
}

fn hunk_counts(ops: &[(char, String)], start: usize, end: usize) -> (usize, usize, usize, usize) {
    let mut old_line = 1usize;
    let mut new_line = 1usize;
    for (tag, _) in &ops[..start] {
        match *tag {
            ' ' => {
                old_line += 1;
                new_line += 1;
            }
            '-' => old_line += 1,
            '+' => new_line += 1,
            _ => {}
        }
    }
    let mut old_count = 0usize;
    let mut new_count = 0usize;
    for (tag, _) in &ops[start..end] {
        match *tag {
            ' ' => {
                old_count += 1;
                new_count += 1;
            }
            '-' => old_count += 1,
            '+' => new_count += 1,
            _ => {}
        }
    }
    (old_line, old_count, new_line, new_count)
}

fn lcs_table(a: &[&str], b: &[&str]) -> Vec<Vec<usize>> {
    let mut dp = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..a.len() {
        for j in 0..b.len() {
            dp[i + 1][j + 1] = if a[i] == b[j] {
                dp[i][j] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    dp
}

fn normalize_requested_paths(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    if paths.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "対象ファイルを 1 つ以上指定してください",
        ));
    }
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for p in paths {
        let rel = normalize_relative_path(p)?;
        let key = rel.to_string_lossy().to_string();
        if seen.insert(key) {
            out.push(rel);
        }
    }
    Ok(out)
}

fn normalize_relative_path(path: &Path) -> io::Result<PathBuf> {
    use std::path::Component;
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "対象パスが空です",
        ));
    }
    if path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("絶対パスは指定できません: {}", path.display()),
        ));
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("パストラバーサルは指定できません: {}", path.display()),
                ))
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("絶対パスは指定できません: {}", path.display()),
                ))
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "対象パスが空です",
        ));
    }
    if is_protected_relative_path(&out) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("保護領域は対象にできません: {}", out.display()),
        ));
    }
    Ok(out)
}

fn is_protected_relative_path(path: &Path) -> bool {
    path.components().any(|c| match c {
        std::path::Component::Normal(name) => {
            let s = name.to_string_lossy();
            s == ".git" || s.starts_with(".hako-")
        }
        _ => false,
    })
}

fn symlink_meta_opt(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn canonical_workspace_base(workspace: &Path) -> io::Result<PathBuf> {
    if workspace.exists() {
        return fs::canonicalize(workspace);
    }
    let parent = workspace
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    fs::canonicalize(parent)
}

fn ensure_safe_snapshot_target(snapshot_dir: &Path, rel: &Path) -> io::Result<()> {
    // snapshot is validated as non-symlink dir; ensure rel does not traverse via symlink inside snapshot
    let root = fs::canonicalize(snapshot_dir)?;
    let target = snapshot_dir.join(rel);
    if let Some(meta) = symlink_meta_opt(&target)? {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "スナップショット内のシンボリックリンクは対象にできません: {}",
                    rel.display()
                ),
            ));
        }
        let canon = fs::canonicalize(&target)?;
        if !canon.starts_with(&root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("スナップショット外を参照しています: {}", rel.display()),
            ));
        }
    }
    // also check parents for symlinks
    let mut cur = snapshot_dir.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(c) = comp {
            cur.push(c);
            if let Some(meta) = symlink_meta_opt(&cur)? {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "スナップショット内のシンボリックリンクを経由できません: {}",
                            rel.display()
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn ensure_safe_workspace_target(
    workspace: &Path,
    workspace_base: &Path,
    rel: &Path,
    for_write: bool,
) -> io::Result<()> {
    // walk existing ancestors and ensure no symlink escapes workspace
    let mut cur = workspace.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(c) = comp {
            cur.push(c);
            if let Some(meta) = symlink_meta_opt(&cur)? {
                if meta.file_type().is_symlink() {
                    let canon = fs::canonicalize(&cur)?;
                    if !canon.starts_with(workspace_base) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "ワークスペース外シンボリックリンクは対象にできません: {}",
                                rel.display()
                            ),
                        ));
                    }
                    // even inside-workspace symlink is risky for restore target
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("シンボリックリンクは対象にできません: {}", rel.display()),
                    ));
                }
                // if it's an existing dir on the path to a file target, reject (target must be file path)
                if meta.is_dir() && cur != workspace.join(rel) {
                    // parent component is a real dir: ok
                }
            }
        }
    }
    let target = workspace.join(rel);
    if let Some(meta) = symlink_meta_opt(&target)? {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("シンボリックリンクは対象にできません: {}", rel.display()),
            ));
        }
        let canon = fs::canonicalize(&target)?;
        let ws_canon = if workspace.exists() {
            fs::canonicalize(workspace)?
        } else {
            workspace_base.to_path_buf()
        };
        if !canon.starts_with(&ws_canon) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ワークスペース外は対象にできません: {}", rel.display()),
            ));
        }
        if for_write && meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ディレクトリは対象にできません: {}", rel.display()),
            ));
        }
    }
    Ok(())
}

fn restore_one_file(
    snapshot_dir: &Path,
    workspace: &Path,
    workspace_base: &Path,
    rel: &Path,
) -> io::Result<()> {
    let src = snapshot_dir.join(rel);
    let dst = workspace.join(rel);
    ensure_safe_workspace_target(workspace, workspace_base, rel, true)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
        // ensure parent chain is safe (no symlink)
        let mut cur = workspace.to_path_buf();
        for comp in rel.parent().unwrap_or_else(|| Path::new("")).components() {
            if let std::path::Component::Normal(c) = comp {
                cur.push(c);
                if let Some(meta) = symlink_meta_opt(&cur)? {
                    if meta.file_type().is_symlink() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("シンボリックリンクを経由できません: {}", rel.display()),
                        ));
                    }
                }
            }
        }
    }
    // replace file atomically-ish: write temp then rename
    let tmp = dst.with_file_name(format!(".hako-restore-tmp-{}", unique_suffix()));
    fs::copy(&src, &tmp)?;
    // preserve no mode on non-unix special; copy is enough
    if let Err(e) = fs::rename(&tmp, &dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn delete_one_workspace_file(
    workspace: &Path,
    workspace_base: &Path,
    rel: &Path,
) -> io::Result<()> {
    let dst = workspace.join(rel);
    ensure_safe_workspace_target(workspace, workspace_base, rel, true)?;
    let meta = fs::symlink_metadata(&dst)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("削除対象が通常ファイルではありません: {}", rel.display()),
        ));
    }
    fs::remove_file(dst)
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
    fn diff_files_shows_unified_line_preview_for_modified_file() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "line1\nline2\nline3\n").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();
        fs::write(ws.join("a.txt"), "line1\nchanged\nline3\n").unwrap();

        let previews = diff_files(&rec.path, &ws, &[PathBuf::from("a.txt")]).unwrap();
        assert_eq!(previews.len(), 1);
        assert_eq!(previews[0].path, PathBuf::from("a.txt"));
        assert_eq!(previews[0].status, FileDiffStatus::Modified);
        assert!(previews[0].unified.contains("--- a/a.txt"));
        assert!(previews[0].unified.contains("+++ b/a.txt"));
        assert!(previews[0].unified.contains("-line2"));
        assert!(previews[0].unified.contains("+changed"));
    }

    #[test]
    fn diff_files_skips_binary_and_too_large() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("bin.dat"), [0u8, 1, 2, 3, 0, 4]).unwrap();
        let big = "x".repeat((256 * 1024) + 10);
        fs::write(ws.join("big.txt"), big).unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();
        fs::write(ws.join("bin.dat"), [0u8, 9, 2, 3, 0, 4]).unwrap();
        fs::write(ws.join("big.txt"), "small now").unwrap();

        let previews = diff_files(
            &rec.path,
            &ws,
            &[PathBuf::from("bin.dat"), PathBuf::from("big.txt")],
        )
        .unwrap();
        assert_eq!(previews[0].status, FileDiffStatus::Binary);
        assert!(previews[0].unified.contains("binary"));
        assert_eq!(previews[1].status, FileDiffStatus::TooLarge);
        assert!(previews[1].unified.contains("too large"));
    }

    #[test]
    fn restore_files_restores_selected_only_and_deletes_workspace_only_file() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("keep.txt"), "keep-original").unwrap();
        fs::write(ws.join("target.txt"), "old").unwrap();
        // file that will exist only in workspace later
        let rec = create_snapshot(&ws, &snaps).unwrap();

        fs::write(ws.join("keep.txt"), "keep-changed").unwrap();
        fs::write(ws.join("target.txt"), "corrupted").unwrap();
        fs::write(ws.join("extra.txt"), "workspace only").unwrap();

        let result = restore_files(
            &rec.path,
            &ws,
            &[PathBuf::from("target.txt"), PathBuf::from("extra.txt")],
            false,
        )
        .unwrap();
        assert_eq!(result.restored, vec![PathBuf::from("target.txt")]);
        assert_eq!(result.deleted, vec![PathBuf::from("extra.txt")]);
        assert!(result.unchanged.is_empty());

        // selected restored
        assert_eq!(fs::read_to_string(ws.join("target.txt")).unwrap(), "old");
        // workspace-only selected file deleted (restore snapshot state)
        assert!(!ws.join("extra.txt").exists());
        // non-selected file untouched
        assert_eq!(
            fs::read_to_string(ws.join("keep.txt")).unwrap(),
            "keep-changed"
        );
    }

    #[test]
    fn restore_files_dry_run_does_not_change_workspace() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "old").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();
        fs::write(ws.join("a.txt"), "new").unwrap();
        fs::write(ws.join("extra.txt"), "only").unwrap();

        let result = restore_files(
            &rec.path,
            &ws,
            &[PathBuf::from("a.txt"), PathBuf::from("extra.txt")],
            true,
        )
        .unwrap();
        assert_eq!(result.restored, vec![PathBuf::from("a.txt")]);
        assert_eq!(result.deleted, vec![PathBuf::from("extra.txt")]);
        // dry-run: no actual changes
        assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "new");
        assert_eq!(fs::read_to_string(ws.join("extra.txt")).unwrap(), "only");
    }

    #[test]
    fn selective_ops_reject_traversal_absolute_and_protected_paths() {
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "ok").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();

        let bad = vec![
            PathBuf::from("../secret.txt"),
            PathBuf::from("/etc/passwd"),
            PathBuf::from(".git/config"),
            PathBuf::from(".hako-guard/state.json"),
        ];
        for p in bad {
            let err = diff_files(&rec.path, &ws, std::slice::from_ref(&p)).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "diff should reject {}",
                p.display()
            );
            let err = restore_files(&rec.path, &ws, std::slice::from_ref(&p), false).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "restore should reject {}",
                p.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn selective_ops_reject_symlink_targets() {
        use std::os::unix::fs::symlink;
        let layout = TempLayout::new();
        let ws = layout.path("ws");
        let snaps = layout.path("snaps");
        let outside = layout.path("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "outside").unwrap();
        fs::write(ws.join("real.txt"), "inside").unwrap();
        let rec = create_snapshot(&ws, &snaps).unwrap();

        // symlink inside workspace pointing outside
        symlink(outside.join("secret.txt"), ws.join("leak.txt")).unwrap();
        let err = diff_files(&rec.path, &ws, &[PathBuf::from("leak.txt")]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err = restore_files(&rec.path, &ws, &[PathBuf::from("leak.txt")], true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // ensure outside file untouched
        assert_eq!(
            fs::read_to_string(outside.join("secret.txt")).unwrap(),
            "outside"
        );
    }
}
