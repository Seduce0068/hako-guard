use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: String,
    pub path: PathBuf,
    pub file_count: usize,
}

/// 作業フォルダの自動スナップショットを作成する。
pub fn create_snapshot(workspace: &Path, snapshot_root: &Path) -> io::Result<SnapshotRecord> {
    if !workspace.exists() {
        fs::create_dir_all(workspace)?;
    }
    fs::create_dir_all(snapshot_root)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let id = format!("snap-{}", ts);
    let dest = snapshot_root.join(&id);
    fs::create_dir_all(&dest)?;

    let file_count = copy_dir_recursive(workspace, &dest)?;
    Ok(SnapshotRecord {
        id,
        path: dest,
        file_count,
    })
}

/// スナップショットから作業フォルダを丸ごと復元する（1 ボタン Undo）。
pub fn restore_snapshot(snapshot_dir: &Path, workspace: &Path) -> io::Result<usize> {
    if !snapshot_dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "復元元のスナップショットが見つかりません",
        ));
    }
    if workspace.exists() {
        clear_dir_contents(workspace)?;
    } else {
        fs::create_dir_all(workspace)?;
    }
    copy_dir_recursive(snapshot_dir, workspace)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<usize> {
    let mut count = 0usize;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if file_name == ".hako-snapshots" {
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

fn clear_dir_contents(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == ".hako-snapshots" {
            continue;
        }
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!(
            "hako-guard-snap-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let ws = base.join("ws");
        let snaps = base.join("snaps");
        fs::create_dir_all(ws.join("sub")).unwrap();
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

        let _ = fs::remove_dir_all(&base);
    }
}
