use std::env;
use std::path::PathBuf;
use std::process;
use std::time::Duration;

use hako_guard::audit;
use hako_guard::budget;
use hako_guard::guard;
use hako_guard::runner::{self, RunRequest};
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
        "run" => {
            if let Err(code) = cmd_run(&args[2..]) {
                process::exit(code);
            }
        }
        "check" => {
            if let Err(code) = cmd_check(&args[2..]) {
                process::exit(code);
            }
        }
        _ => print_usage(),
    }
}
fn cmd_run(args: &[String]) -> Result<(), i32> {
    let mut workspace: Option<PathBuf> = None;
    let mut timeout_secs: u64 = runner::DEFAULT_TIMEOUT_SECS;
    let mut auto_rollback = false;
    let mut command: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse::<u64>().map_err(|_| {
                    eprintln!("--timeout には秒数（整数）を指定してください。");
                    2
                })?;
                i += 2;
            }
            "--auto-rollback" => {
                auto_rollback = true;
                i += 1;
            }
            "--" => {
                command = args[i + 1..].to_vec();
                break;
            }
            other if other.starts_with("--timeout=") => {
                let value = other.trim_start_matches("--timeout=");
                timeout_secs = value.parse::<u64>().map_err(|_| {
                    eprintln!("--timeout には秒数（整数）を指定してください。");
                    2
                })?;
                i += 1;
            }
            other if other.starts_with("--workspace=") => {
                let value = other.trim_start_matches("--workspace=");
                workspace = Some(PathBuf::from(value));
                i += 1;
            }
            other => {
                eprintln!("不明な引数です: {}", other);
                print_usage();
                return Err(2);
            }
        }
    }

    if command.is_empty() {
        eprintln!("実行するコマンドを -- の後に指定してください。");
        print_usage();
        return Err(2);
    }
    if timeout_secs == 0 {
        eprintln!("--timeout は 1 秒以上を指定してください。");
        return Err(2);
    }

    let budget_path = workspace
        .as_ref()
        .map(|ws| ws.join(".hako-budget.state"))
        .unwrap_or_else(|| PathBuf::from(".hako-budget.state"));
    let mut budget = budget::BudgetGuard::load_or_new(&budget_path, 20, 500);

    let mut request = RunRequest::new(command)
        .with_timeout(Duration::from_secs(timeout_secs))
        .with_auto_rollback(auto_rollback);
    if let Some(ws) = workspace.as_ref() {
        request = request.with_workspace(ws.clone());
    }

    let report = runner::run_governed(&request, &mut budget).map_err(|err| {
        eprintln!("実行に失敗しました: {}", err);
        1
    })?;

    // 予算状態を保存（拒否時も日付リセット等があり得るため保存する）。
    if let Err(err) = budget.save(&budget_path) {
        eprintln!("予算状態の保存に失敗しました: {}", err);
        return Err(1);
    }

    print_run_report(&report);

    if report.is_success() {
        Ok(())
    } else {
        Err(1)
    }
}

fn print_run_report(report: &runner::RunReport) {
    let outcome = match report.outcome {
        runner::RunOutcome::Completed => "完了",
        runner::RunOutcome::Denied => "拒否",
        runner::RunOutcome::TimedOut => "タイムアウト",
        runner::RunOutcome::Failed => "失敗",
    };
    println!("結果: {}", outcome);
    if let Some(code) = report.exit_code {
        println!("終了コード: {}", code);
    }
    if report.timed_out {
        println!("タイムアウト: yes");
    }
    if report.estop_blocked {
        println!("E-STOP: 有効（実行拒否）");
    }
    if report.budget_blocked {
        println!("予算: 上限超過（実行拒否）");
    }
    if let Some(snapshot_id) = report.snapshot_id.as_ref() {
        println!("スナップショット: {}", snapshot_id);
    }
    if !report.changed_files.is_empty() {
        println!("変更ファイル: {}", report.changed_files.len());
        for path in &report.changed_files {
            println!("  - {}", path);
        }
    }
    if !report.violations.is_empty() {
        println!("違反/警告:");
        for violation in &report.violations {
            println!("  - {}", violation);
        }
    }
    if report.rollback_performed {
        println!("自動ロールバック: 実行済み");
    }
    println!(
        "検査: {}",
        if report.inspection_passed {
            "合格"
        } else {
            "不合格"
        }
    );

    if !report.stdout.is_empty() {
        println!("--- stdout ---");
        print!("{}", report.stdout);
        if !report.stdout.ends_with('\n') {
            println!();
        }
    }
    if !report.stderr.is_empty() {
        println!("--- stderr ---");
        print!("{}", report.stderr);
        if !report.stderr.ends_with('\n') {
            println!();
        }
    }
}

fn cmd_check(args: &[String]) -> Result<(), i32> {
    let mut workspace = PathBuf::from(".");
    let mut preset = guard::SafetyPreset::WorkspaceOnly;
    let mut path: Option<String> = None;
    let mut command: Option<String> = None;
    let mut text: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--preset" if i + 1 < args.len() => {
                preset = match args[i + 1].as_str() {
                    "readonly" | "read-only" => guard::SafetyPreset::ReadOnly,
                    "workspace" | "workspace-only" => guard::SafetyPreset::WorkspaceOnly,
                    "external" | "external-with-confirm" => {
                        guard::SafetyPreset::ExternalWithConfirm
                    }
                    other => {
                        eprintln!("不明なプリセットです: {other} (readonly|workspace|external)");
                        return Err(2);
                    }
                };
                i += 2;
            }
            "--path" if i + 1 < args.len() => {
                path = Some(args[i + 1].clone());
                i += 2;
            }
            "--cmd" if i + 1 < args.len() => {
                command = Some(args[i + 1].clone());
                i += 2;
            }
            "--text" if i + 1 < args.len() => {
                text = Some(args[i + 1].clone());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            other => {
                eprintln!("不明な引数です: {other}");
                return Err(2);
            }
        }
    }

    let modes = [path.is_some(), command.is_some(), text.is_some()]
        .iter()
        .filter(|v| **v)
        .count();
    if modes != 1 {
        eprintln!("check は --path / --cmd / --text のいずれか1つを指定してください。");
        return Err(2);
    }

    if let Some(p) = path {
        let res = guard::simulate_path_access(&workspace, std::path::Path::new(&p), preset);
        if json {
            println!(
                "{{\"kind\":\"path\",\"allowed\":{},\"reason\":{},\"hint\":{},\"target\":{}}}",
                if res.allowed { "true" } else { "false" },
                json_str(&res.reason),
                json_str(&res.hint),
                json_str(&p)
            );
        } else if res.allowed {
            println!("ALLOW path: {p}");
            println!("理由: {}", res.reason);
            println!("次の一手: {}", res.hint);
        } else {
            println!("DENY path: {p}");
            println!("理由: {}", res.reason);
            println!("次の一手: {}", res.hint);
        }
        return if res.allowed { Ok(()) } else { Err(2) };
    }

    if let Some(cmd) = command {
        let res = guard::simulate_command(&cmd);
        if json {
            let pat = match &res.pattern {
                Some(v) => json_str(v),
                None => "null".to_string(),
            };
            println!(
                "{{\"kind\":\"command\",\"allowed\":{},\"reason\":{},\"pattern\":{},\"hint\":{},\"target\":{}}}",
                if res.allowed { "true" } else { "false" },
                json_str(&res.reason),
                pat,
                json_str(&res.hint),
                json_str(&cmd)
            );
        } else if res.allowed {
            println!("ALLOW command");
            println!("理由: {}", res.reason);
            println!("次の一手: {}", res.hint);
        } else {
            println!("DENY command");
            println!("理由: {}", res.reason);
            if let Some(pat) = &res.pattern {
                println!("該当パターン: {pat}");
            }
            println!("次の一手: {}", res.hint);
        }
        return if res.allowed { Ok(()) } else { Err(2) };
    }

    if let Some(input) = text {
        let res = guard::simulate_secret_scan(&input);
        if json {
            let kind = match &res.kind {
                Some(v) => json_str(v),
                None => "null".to_string(),
            };
            let snippet = match &res.masked_snippet {
                Some(v) => json_str(v),
                None => "null".to_string(),
            };
            println!(
                "{{\"kind\":\"secret\",\"detected\":{},\"secret_kind\":{},\"masked_snippet\":{},\"hint\":{}}}",
                if res.detected { "true" } else { "false" },
                kind,
                snippet,
                json_str(&res.hint)
            );
        } else if res.detected {
            println!("DENY secret");
            println!("種別: {}", res.kind.as_deref().unwrap_or("unknown"));
            if let Some(snippet) = &res.masked_snippet {
                println!("マスク済みスニペット: {snippet}");
            }
            println!("次の一手: {}", res.hint);
        } else {
            println!("ALLOW secret");
            println!("理由: 既知の秘密情報パターンは検出されませんでした。");
            println!("次の一手: {}", res.hint);
        }
        return if res.detected { Err(2) } else { Ok(()) };
    }

    Err(2)
}

fn json_str(s: &str) -> String {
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

fn print_usage() {
    println!("hako-guard — 非エンジニア向けローカル外部ガバナー (MVP)");
    println!("使い方:");
    println!("  hako-guard serve --workspace <DIR> --port <PORT>");
    println!("  hako-guard snapshot <WORKSPACE_DIR>");
    println!("  hako-guard restore <SNAPSHOT_DIR> <WORKSPACE_DIR>");
    println!("  hako-guard snapshots <WORKSPACE_DIR>");
    println!("  hako-guard diff <SNAPSHOT_DIR> <WORKSPACE_DIR>");
    println!("  hako-guard log [--limit N] [--file <AUDIT_JSONL>]");
    println!("  hako-guard run [--workspace <DIR>] [--timeout <SECS>] [--auto-rollback] -- <CMD> [ARGS...]");
    println!("  hako-guard check [--workspace <DIR>] [--preset readonly|workspace|external] (--path <PATH> | --cmd <COMMAND> | --text <TEXT>) [--json]");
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
