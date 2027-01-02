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
}
