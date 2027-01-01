use std::env;
use std::path::PathBuf;
use std::process;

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
        _ => print_usage(),
    }
}

fn print_usage() {
    println!("hako-guard — 非エンジニア向けローカル外部ガバナー (MVP)");
    println!("使い方:");
    println!("  hako-guard serve --workspace <DIR> --port <PORT>");
    println!("  hako-guard snapshot <WORKSPACE_DIR>");
    println!("  hako-guard restore <SNAPSHOT_DIR> <WORKSPACE_DIR>");
}
