use std::env;
use std::path::PathBuf;
use std::process;

use hako_guard::audit;
use hako_guard::snapshot;
use hako_guard::ui;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    match args[1].as_str() {
        "serve" => {
            let mut workspace = PathBuf::from("./demo-box");
            let mut port: u16 = 18420;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--workspace" if i + 1 < args.len() => {
                        workspace = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--port" if i + 1 < args.len() => {
                        port = args[i + 1].parse().unwrap_or(18420);
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if let Err(err) = ui::serve_local(&workspace, port) {
                eprintln!("起動に失敗しました: {}", err);
                process::exit(1);
            }
        }
        "snapshot" => {
            let ws = PathBuf::from(args.get(2).map(String::as_str).unwrap_or("./demo-box"));
            let snap_root = ws.join(".hako-snapshots");
            match snapshot::create_snapshot(&ws, &snap_root) {
                Ok(rec) => println!(
                    "スナップショット作成完了: {} ({} 件)",
                    rec.id, rec.file_count
                ),
                Err(err) => {
                    eprintln!("スナップショット作成に失敗しました: {}", err);
                    process::exit(1);
                }
            }
        }
        "restore" => {
            if args.len() < 4 {
                eprintln!("使い方: hako-guard restore <snapshot_dir> <workspace_dir>");
                process::exit(1);
            }
            let snap_dir = PathBuf::from(&args[2]);
            let ws = PathBuf::from(&args[3]);
            match snapshot::restore_snapshot(&snap_dir, &ws) {
                Ok(n) => println!("完全復元完了: {} 件", n),
                Err(err) => {
                    eprintln!("復元に失敗しました: {}", err);
                    process::exit(1);
                }
            }
        }
        "snapshots" => {
            let dir = PathBuf::from(args.get(2).map(String::as_str).unwrap_or("./demo-box"));
            let snap_root = resolve_snapshot_root(&dir);
            match snapshot::list_snapshots(&snap_root) {
                Ok(records) => {
                    if records.is_empty() {
                        println!("スナップショットはありません。");
                    } else {
                        for rec in records {
                            println!("{} ({} 件) {}", rec.id, rec.file_count, rec.path.display());
                        }
                    }
                }
                Err(err) => {
                    eprintln!("スナップショット一覧の取得に失敗しました: {}", err);
                    process::exit(1);
                }
            }
        }
        "diff" => {
            if args.len() < 4 {
                eprintln!("使い方: hako-guard diff <snapshot_dir> <workspace_dir>");
                process::exit(1);
            }
            let snap_dir = PathBuf::from(&args[2]);
            let ws = PathBuf::from(&args[3]);
            match snapshot::diff_workspace_against_snapshot(&snap_dir, &ws) {
                Ok(diff) => print_diff(&diff),
                Err(err) => {
                    eprintln!("差分の確認に失敗しました: {}", err);
                    process::exit(1);
                }
            }
        }
        "log" => {
            let mut limit: usize = 20;
            let mut file = PathBuf::from("./demo-box/.hako-audit/audit.jsonl");
            let mut i = 2;
            while i < args.len() {
                if let Some(value) = args[i].strip_prefix("--limit=") {
                    limit = value.parse().unwrap_or(20);
                    i += 1;
                } else if let Some(value) = args[i].strip_prefix("--file=") {
                    file = PathBuf::from(value);
                    i += 1;
                } else if args[i] == "--limit" && i + 1 < args.len() {
                    limit = args[i + 1].parse().unwrap_or(20);
                    i += 2;
                } else if args[i] == "--file" && i + 1 < args.len() {
                    file = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match audit::read_recent_events_with_rotations(
                &file,
                audit::DEFAULT_MAX_GENERATIONS,
                limit,
            ) {
                Ok(read) => print_audit_events(&read),
                Err(err) => {
                    eprintln!("監査ログの読み込みに失敗しました: {}", err);
                    process::exit(1);
                }
            }
        }
        _ => print_usage(),
    }
}

fn print_usage() {
    println!("hako-guard — 非エンジニア向けローカル外部ガバナー (MVP)");
    println!("使い方:");
    println!("  hako-guard serve --workspace <DIR> --port <PORT>");
    println!("  hako-guard snapshot <WORKSPACE_DIR>");
    println!("  hako-guard restore <SNAPSHOT_DIR> <WORKSPACE_DIR>");
    println!("  hako-guard snapshots <WORKSPACE_DIR>");
    println!("  hako-guard diff <SNAPSHOT_DIR> <WORKSPACE_DIR>");
    println!("  hako-guard log [--limit N] [--file <AUDIT_JSONL>]");
}

fn print_audit_events(read: &audit::AuditRead) {
    if read.events.is_empty() {
        if read.skipped_lines > 0 {
            println!(
                "監査イベントはありません（読み取れなかった行: {} 件）。",
                read.skipped_lines
            );
        } else {
            println!("監査イベントはまだありません。");
        }
        return;
    }
    if read.skipped_lines > 0 {
        println!(
            "監査ログ: 直近 {} 件（読み取れなかった行: {} 件）",
            read.events.len(),
            read.skipped_lines
        );
    } else {
        println!("監査ログ: 直近 {} 件", read.events.len());
    }
    for event in &read.events {
        let (date, time) = format_unix_datetime(event.ts_unix);
        println!("---");
        println!("日時: {} {}", date, time);
        println!("種類: {}", plain_event_kind(&event.event_kind));
        println!("操作: {}", display_audit_text(&event.action));
        println!("判定: {}", plain_decision(&event.decision));
        if !event.reason.trim().is_empty() {
            println!("理由: {}", display_audit_text(&event.reason));
        }
        if !event.detail.trim().is_empty() {
            println!("詳細: {}", display_audit_text(&event.detail));
        }
    }
}

fn format_unix_datetime(ts_unix: u64) -> (String, String) {
    let date = hako_guard::budget::date_key_from_unix_secs(ts_unix);
    let seconds_of_day = ts_unix % 86_400;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    (date, format!("{:02}:{:02}:{:02} UTC", hour, minute, second))
}

fn plain_event_kind(kind: &str) -> String {
    let label = match kind {
        "guard_decision" => "操作の確認",
        "snapshot" => "復元ポイントの作成",
        "restore" => "作業前の状態への復元",
        "estop" => "緊急停止",
        "recovery" => "再開の選択",
        "inspect" => "変更の確認",
        _ => return display_audit_text(kind),
    };
    format!("{}（{}）", label, display_audit_text(kind))
}

fn plain_decision(decision: &str) -> String {
    let label = match decision {
        "allow" => "許可",
        "deny" => "禁止",
        "needs_confirmation" => "確認が必要",
        "approved" => "合格",
        "rejected" => "不合格",
        _ => return display_audit_text(decision),
    };
    format!("{}（{}）", label, display_audit_text(decision))
}

fn display_audit_text(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_string()
}

fn resolve_snapshot_root(dir: &PathBuf) -> PathBuf {
    let nested = dir.join(".hako-snapshots");
    if nested.is_dir() {
        return nested;
    }
    if dir.file_name().and_then(|name| name.to_str()) == Some(".hako-snapshots") {
        return dir.clone();
    }
    let looks_like_root = std::fs::read_dir(dir)
        .map(|entries| {
            entries.filter_map(Result::ok).any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("snap-"))
                    && entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
            })
        })
        .unwrap_or(false);
    if looks_like_root {
        dir.clone()
    } else {
        nested
    }
}

fn print_diff(diff: &snapshot::SnapshotDiff) {
    if diff.is_empty() {
        println!("差分はありません。");
        return;
    }
    println!("追加: {} 件", diff.added.len());
    for path in &diff.added {
        println!("  {}", path.display());
    }
    println!("変更: {} 件", diff.modified.len());
    for path in &diff.modified {
        println!("  {}", path.display());
    }
    println!("削除: {} 件", diff.deleted.len());
    for path in &diff.deleted {
        println!("  {}", path.display());
    }
}
