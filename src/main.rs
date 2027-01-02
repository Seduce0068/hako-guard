use std::env;
use std::path::PathBuf;
use std::process;
use std::time::Duration;

use hako_guard::audit;
use hako_guard::budget;
use hako_guard::config;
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
        "status" => {
            if let Err(code) = cmd_status(&args[2..]) {
                process::exit(code);
            }
        }
        "undo" => {
            if let Err(code) = cmd_undo(&args[2..]) {
                process::exit(code);
            }
        }
        "support-bundle" | "support" => {
            if let Err(code) = cmd_support_bundle(&args[2..]) {
                process::exit(code);
            }
        }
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
            // subcommands: snapshot diff/restore ... ; otherwise create snapshot (backward compat)
            let sub = args.get(2).map(String::as_str);
            match sub {
                Some("diff") => cmd_snapshot_diff(&args[3..]),
                Some("restore") => cmd_snapshot_restore(&args[3..]),
                Some("verify") => {
                    if let Err(code) = cmd_snapshot_verify(&args[3..]) {
                        process::exit(code);
                    }
                }
                Some("prune") => {
                    if let Err(code) = cmd_snapshot_prune(&args[3..]) {
                        process::exit(code);
                    }
                }
                _ => {
                    let ws = PathBuf::from(sub.unwrap_or("./demo-box"));
                    let snap_root = ws.join(".hako-snapshots");
                    match snapshot::create_snapshot(&ws, &snap_root) {
                        Ok(rec) => println!(
                            "スナップショット作成完了: {} ({} 件)",
                            rec.id, rec.file_count
                        ),
                        Err(err) => {
                            eprintln!("スナップショット作成に失敗しました: {}", err);
                            eprintln!(
                                "ヒント: ワークスペースのパスと書き込み権限を確認してください。"
                            );
                            process::exit(1);
                        }
                    }
                }
            }
        }
        "restore" => {
            if args.len() < 4 {
                eprintln!("使い方: hako-guard restore <snapshot_dir> <workspace_dir> [--file <REL_PATH> ...] [--dry-run]");
                eprintln!("ヒント: `hako-guard snapshots <WORKSPACE_DIR>` で復元元を確認し、簡単に戻すなら `hako-guard undo --workspace <WORKSPACE_DIR>` が使えます。");
                process::exit(1);
            }
            let snap_dir = PathBuf::from(&args[2]);
            let ws = PathBuf::from(&args[3]);
            let files = parse_file_args(&args[4..]);
            let dry_run = has_flag(&args[4..], "--dry-run");
            if files.is_empty() {
                if dry_run {
                    eprintln!("--dry-run は --file 指定時のみ使用できます。");
                    process::exit(1);
                }
                match snapshot::restore_snapshot(&snap_dir, &ws) {
                    Ok(n) => println!("完全復元完了: {} 件", n),
                    Err(err) => {
                        eprintln!("復元に失敗しました: {}", err);
                        eprintln!("ヒント: スナップショットのパスとワークスペースを確認してください。`hako-guard snapshots <WORKSPACE_DIR>` で一覧を確認できます。");
                        process::exit(1);
                    }
                }
            } else {
                match snapshot::restore_files(&snap_dir, &ws, &files, dry_run) {
                    Ok(result) => print_restore_files_result(&result, dry_run),
                    Err(err) => {
                        eprintln!("復元に失敗しました: {}", err);
                        eprintln!("ヒント: スナップショットのパスとワークスペースを確認してください。`hako-guard snapshots <WORKSPACE_DIR>` で一覧を確認できます。");
                        process::exit(1);
                    }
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
            // backward compat: hako-guard diff <snapshot_dir> <workspace_dir>
            // new: hako-guard diff <snapshot_dir> <workspace_dir> --file <rel> [--file <rel>...]
            if args.len() < 4 {
                eprintln!("使い方: hako-guard diff <snapshot_dir> <workspace_dir> [--file <REL_PATH> ...]");
                eprintln!("ヒント: `hako-guard snapshots <WORKSPACE_DIR>` で比較するスナップショットを確認してください。");
                process::exit(1);
            }
            let snap_dir = PathBuf::from(&args[2]);
            let ws = PathBuf::from(&args[3]);
            let files = parse_file_args(&args[4..]);
            if files.is_empty() {
                match snapshot::diff_workspace_against_snapshot(&snap_dir, &ws) {
                    Ok(diff) => print_diff(&diff),
                    Err(err) => {
                        eprintln!("差分の確認に失敗しました: {}", err);
                        eprintln!("ヒント: `hako-guard snapshots <WORKSPACE_DIR>` でスナップショット名を確認してください。");
                        process::exit(1);
                    }
                }
            } else {
                match snapshot::diff_files(&snap_dir, &ws, &files) {
                    Ok(previews) => print_file_previews(&previews),
                    Err(err) => {
                        eprintln!("差分の確認に失敗しました: {}", err);
                        eprintln!("ヒント: `hako-guard snapshots <WORKSPACE_DIR>` でスナップショット名を確認してください。");
                        process::exit(1);
                    }
                }
            }
        }

        "log" => {
            if args.get(2).map(String::as_str) == Some("verify") {
                let mut file = PathBuf::from("./demo-box/.hako-audit/audit.jsonl");
                let mut json = false;
                let mut i = 3;
                while i < args.len() {
                    if let Some(value) = args[i].strip_prefix("--file=") {
                        file = PathBuf::from(value);
                        i += 1;
                    } else if args[i] == "--file" && i + 1 < args.len() {
                        file = PathBuf::from(&args[i + 1]);
                        i += 2;
                    } else if args[i] == "--json" {
                        json = true;
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                match audit::verify_log(&file, audit::DEFAULT_MAX_GENERATIONS) {
                    Ok(report) => {
                        if json {
                            print_verify_report_json(&report);
                        } else {
                            print_verify_report(&report);
                        }
                        if !report.ok {
                            process::exit(4);
                        }
                    }
                    Err(err) => {
                        eprintln!("監査ログの検証に失敗しました: {}", err);
                        process::exit(1);
                    }
                }
            } else {
                let mut limit: usize = 20;
                let mut file = PathBuf::from("./demo-box/.hako-audit/audit.jsonl");
                let mut filter: Option<String> = None;
                let mut kind: Option<String> = None;
                let mut decision: Option<String> = None;
                let mut format = "text".to_string();
                let mut i = 2;
                while i < args.len() {
                    if let Some(value) = args[i].strip_prefix("--limit=") {
                        limit = value.parse().unwrap_or(20);
                        i += 1;
                    } else if let Some(value) = args[i].strip_prefix("--file=") {
                        file = PathBuf::from(value);
                        i += 1;
                    } else if let Some(value) = args[i].strip_prefix("--filter=") {
                        filter = Some(value.to_string());
                        i += 1;
                    } else if let Some(value) = args[i].strip_prefix("--kind=") {
                        kind = Some(value.to_string());
                        i += 1;
                    } else if let Some(value) = args[i].strip_prefix("--decision=") {
                        decision = Some(value.to_string());
                        i += 1;
                    } else if let Some(value) = args[i].strip_prefix("--format=") {
                        format = value.to_string();
                        i += 1;
                    } else if args[i] == "--limit" && i + 1 < args.len() {
                        limit = args[i + 1].parse().unwrap_or(20);
                        i += 2;
                    } else if args[i] == "--file" && i + 1 < args.len() {
                        file = PathBuf::from(&args[i + 1]);
                        i += 2;
                    } else if args[i] == "--filter" && i + 1 < args.len() {
                        filter = Some(args[i + 1].clone());
                        i += 2;
                    } else if args[i] == "--kind" && i + 1 < args.len() {
                        kind = Some(args[i + 1].clone());
                        i += 2;
                    } else if args[i] == "--decision" && i + 1 < args.len() {
                        decision = Some(args[i + 1].clone());
                        i += 2;
                    } else if args[i] == "--format" && i + 1 < args.len() {
                        format = args[i + 1].clone();
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                let query = audit::AuditQuery {
                    kind,
                    decision,
                    keyword: filter,
                    limit,
                };
                match audit::query_events_with_rotations(
                    &file,
                    audit::DEFAULT_MAX_GENERATIONS,
                    &query,
                ) {
                    Ok(read) => match format.as_str() {
                        "json" => print!("{}", audit::export_json(&read.events)),
                        "csv" => print!("{}", audit::export_csv(&read.events)),
                        "text" => print_audit_events(&read),
                        other => {
                            eprintln!("未対応の出力形式です: {} (json|csv|text)", other);
                            process::exit(2);
                        }
                    },
                    Err(err) => {
                        eprintln!("監査ログの読み込みに失敗しました: {}", err);
                        process::exit(1);
                    }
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
        "verify" => {
            if let Err(code) = cmd_snapshot_verify(&args[2..]) {
                process::exit(code);
            }
        }
        "prune" => {
            if let Err(code) = cmd_snapshot_prune(&args[2..]) {
                process::exit(code);
            }
        }
        "budget" => {
            if let Err(code) = cmd_budget(&args[2..]) {
                process::exit(code);
            }
        }
        "init" => {
            if let Err(code) = cmd_init(&args[2..]) {
                process::exit(code);
            }
        }
        "doctor" => {
            if let Err(code) = cmd_doctor(&args[2..]) {
                process::exit(code);
            }
        }
        "help" | "--help" | "-h" => print_usage(),
        _ => {
            let cmd = args[1].as_str();
            eprintln!("不明なコマンドです: {}", cmd);
            eprintln!("ヒント: `hako-guard status` で状態確認、`hako-guard --help` で使い方を確認できます。");
            print_usage();
            process::exit(2);
        }
    }
}
fn cmd_run(args: &[String]) -> Result<(), i32> {
    let mut workspace: Option<PathBuf> = None;
    let mut timeout_secs: u64 = runner::DEFAULT_TIMEOUT_SECS;
    let mut auto_rollback = false;
    let mut command: Vec<String> = Vec::new();
    let mut max_output_bytes: usize = runner::DEFAULT_MAX_OUTPUT_BYTES;
    let mut allow_env: Vec<String> = Vec::new();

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
            "--allow-env" if i + 1 < args.len() => {
                allow_env.push(args[i + 1].clone());
                i += 2;
            }
            "--max-output-bytes" if i + 1 < args.len() => {
                max_output_bytes = args[i + 1].parse::<usize>().map_err(|_| {
                    eprintln!("--max-output-bytes にはバイト数（整数）を指定してください。");
                    2
                })?;
                i += 2;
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
            other if other.starts_with("--allow-env=") => {
                allow_env.push(other.trim_start_matches("--allow-env=").to_string());
                i += 1;
            }
            other if other.starts_with("--max-output-bytes=") => {
                let value = other.trim_start_matches("--max-output-bytes=");
                max_output_bytes = value.parse::<usize>().map_err(|_| {
                    eprintln!("--max-output-bytes にはバイト数（整数）を指定してください。");
                    2
                })?;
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
        .with_auto_rollback(auto_rollback)
        .with_max_output_bytes(max_output_bytes)
        .with_allow_env(allow_env);
    if let Some(ws) = workspace.as_ref() {
        request = request.with_workspace(ws.clone());
    }

    let report = runner::run_governed(&request, &mut budget).map_err(|err| {
        eprintln!("実行に失敗しました: {}", err);
        eprintln!("ヒント: コマンド・ワークスペースのパス・権限を確認してください。");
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
    if report.stdout_truncated || report.stderr_truncated {
        println!(
            "出力切り詰め: stdout={} stderr={}",
            report.stdout_truncated, report.stderr_truncated
        );
    }
    if !report.allowed_env_keys.is_empty() {
        println!("許可envキー: {}", report.allowed_env_keys.join(", "));
    }
    if !report.blocked_env_keys.is_empty() {
        println!("遮断envキー: {}", report.blocked_env_keys.join(", "));
    }
    print_run_hints(report);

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

fn parse_workspace_arg(args: &[String], default: &str) -> Result<PathBuf, i32> {
    let mut workspace = PathBuf::from(default);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            a if a.starts_with("--workspace=") => {
                workspace = PathBuf::from(a.trim_start_matches("--workspace="));
                i += 1;
            }
            "--lang" if i + 1 < args.len() => {
                // 既定は日本語。ja 以外も受け付けるが、現状は日本語ガイダンスを表示する。
                i += 2;
            }
            a if a.starts_with("--lang=") => {
                i += 1;
                let _ = a;
            }
            "--help" | "-h" => {
                print_usage();
                return Err(0);
            }
            a if a.starts_with('-') => {
                eprintln!("不明な引数です: {}", a);
                eprintln!("ヒント: `hako-guard --help` で使い方を確認できます。");
                return Err(2);
            }
            _ => {
                // positional workspace for convenience
                workspace = PathBuf::from(&args[i]);
                i += 1;
            }
        }
    }
    Ok(workspace)
}

fn cmd_status(args: &[String]) -> Result<(), i32> {
    let workspace =
        parse_workspace_arg(args, "./demo-box").map_err(|code| if code == 0 { 0 } else { code })?;
    if !workspace.exists() {
        eprintln!("ワークスペースが見つかりません: {}", workspace.display());
        eprintln!("ヒント: 先に `hako-guard serve --workspace <DIR>` または対象フォルダを指定してください。");
        return Err(2);
    }

    let budget_path = workspace.join(".hako-budget.state");
    let budget = budget::BudgetGuard::load_or_new(&budget_path, 20, 500);
    let snap_root = workspace.join(".hako-snapshots");
    let snapshots = snapshot::list_snapshots(&snap_root).map_err(|err| {
        eprintln!("スナップショット一覧の取得に失敗しました: {}", err);
        eprintln!(
            "ヒント: フォルダの権限を確認するか、`hako-guard snapshot {}` で作成してください。",
            workspace.display()
        );
        1
    })?;
    let audit_file = workspace.join(".hako-audit/audit.jsonl");
    let audit_read =
        audit::read_recent_events_with_rotations(&audit_file, audit::DEFAULT_MAX_GENERATIONS, 5)
            .map_err(|err| {
                eprintln!("監査ログの読み込みに失敗しました: {}", err);
                eprintln!(
                    "ヒント: 監査ログが壊れている場合は `--file` で別ファイルを指定できます。"
                );
                1
            })?;

    println!("=== hako-guard status ===");
    println!("ワークスペース: {}", workspace.display());
    println!(
        "予算(日付 {}): 残り {} / {} 回, 残り {} / {} 円 (使用 {} 回 / {} 円)",
        budget.date_key(),
        budget.remaining_runs(),
        budget.daily_run_limit(),
        budget.remaining_yen(),
        budget.daily_yen_limit(),
        budget.runs_used(),
        budget.yen_used(),
    );

    if let Some(latest) = snapshots.first() {
        println!(
            "最新スナップショット: {} ({} 件) {}",
            latest.id,
            latest.file_count,
            latest.path.display()
        );
        println!("スナップショット総数: {} 件", snapshots.len());
    } else {
        println!("最新スナップショット: なし");
        println!(
            "ヒント: `hako-guard snapshot {}` で復元ポイントを作成できます。",
            workspace.display()
        );
    }

    if let Some(last) = audit_read.events.first() {
        let (date, time) = format_unix_datetime(last.ts_unix);
        println!(
            "最新監査イベント: {} {} / {} / {}",
            date,
            time,
            plain_event_kind(&last.event_kind),
            plain_decision(&last.decision)
        );
        println!("監査イベント表示: 直近 {} 件", audit_read.events.len());
    } else {
        println!("最新監査イベント: なし");
    }
    if audit_read.skipped_lines > 0 {
        println!(
            "注意: 読み取れなかった監査ログ行が {} 件あります。",
            audit_read.skipped_lines
        );
    }
    println!("次の一手: 問題があれば `hako-guard undo --workspace {}`、実行前の確認は `hako-guard serve --workspace {} --port 18420`", workspace.display(), workspace.display());
    Ok(())
}

fn cmd_undo(args: &[String]) -> Result<(), i32> {
    let mut workspace = PathBuf::from("./demo-box");
    let mut list_only = false;
    let mut snapshot_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            a if a.starts_with("--workspace=") => {
                workspace = PathBuf::from(a.trim_start_matches("--workspace="));
                i += 1;
            }
            "--snapshot" if i + 1 < args.len() => {
                snapshot_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            a if a.starts_with("--snapshot=") => {
                snapshot_dir = Some(PathBuf::from(a.trim_start_matches("--snapshot=")));
                i += 1;
            }
            "--list" => {
                list_only = true;
                i += 1;
            }
            "--lang" if i + 1 < args.len() => {
                i += 2;
            }
            a if a.starts_with("--lang=") => {
                let _ = a;
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                return Err(0);
            }
            a if a.starts_with('-') => {
                eprintln!("不明な引数です: {}", a);
                eprintln!("ヒント: `hako-guard undo --workspace <DIR>` の形で実行してください。");
                return Err(2);
            }
            _ => {
                workspace = PathBuf::from(&args[i]);
                i += 1;
            }
        }
    }

    let snap_root = workspace.join(".hako-snapshots");
    let snapshots = snapshot::list_snapshots(&snap_root).map_err(|err| {
        eprintln!("スナップショット一覧の取得に失敗しました: {}", err);
        eprintln!("ヒント: ワークスペースのパスを確認してください。");
        1
    })?;

    if list_only {
        if snapshots.is_empty() {
            println!("スナップショットはありません。");
            println!(
                "ヒント: `hako-guard snapshot {}` で復元ポイントを作成できます。",
                workspace.display()
            );
        } else {
            println!("利用可能なスナップショット（新しい順）:");
            for rec in &snapshots {
                println!("{} ({} 件) {}", rec.id, rec.file_count, rec.path.display());
            }
            println!(
                "ヒント: `hako-guard undo --workspace {}` で最新を復元できます。",
                workspace.display()
            );
        }
        return Ok(());
    }

    let target = if let Some(dir) = snapshot_dir {
        dir
    } else if let Some(latest) = snapshots.first() {
        latest.path.clone()
    } else {
        eprintln!("復元できるスナップショットがありません。");
        eprintln!(
            "ヒント: 先に `hako-guard snapshot {}` で復元ポイントを作成してください。",
            workspace.display()
        );
        return Err(1);
    };

    if !workspace.exists() {
        std::fs::create_dir_all(&workspace).map_err(|err| {
            eprintln!("ワークスペースの作成に失敗しました: {}", err);
            1
        })?;
    }

    match snapshot::restore_snapshot(&target, &workspace) {
        Ok(n) => {
            println!("Undo（完全復元）完了: {} 件", n);
            println!("復元元: {}", target.display());
            println!("ワークスペース: {}", workspace.display());
            println!(
                "ヒント: 状態確認は `hako-guard status --workspace {}`",
                workspace.display()
            );
            Ok(())
        }
        Err(err) => {
            eprintln!("復元に失敗しました: {}", err);
            eprintln!("ヒント: スナップショットのパスとワークスペースを確認してください。一覧は `hako-guard undo --workspace {} --list`", workspace.display());
            Err(1)
        }
    }
}

fn print_run_hints(report: &runner::RunReport) {
    let mut hints: Vec<&str> = Vec::new();
    if report.budget_blocked {
        hints.push("予算超過: `hako-guard status --workspace <DIR>` で残量を確認し、必要なら日次上限の見直しや翌日まで待ってください。");
    }
    if report.estop_blocked {
        hints.push(
            "緊急停止中: ブラウザUIの緊急停止解除、または状態を確認してから再実行してください。",
        );
    }
    if report.timed_out {
        hints.push("タイムアウト: `--timeout <秒>` を大きくするか、コマンドが途中で止まっていないか確認してください。");
    }
    let joined = report.violations.join("\n");
    if joined.contains("保護") || joined.contains("protect") || joined.contains("allowed") {
        hints.push("保護パス違反: ワークスペース内のファイルだけを対象にしてください。`status` で対象フォルダを確認できます。");
    }
    if joined.contains("秘密")
        || joined.contains("secret")
        || joined.contains("key")
        || joined.contains("token")
    {
        hints.push("秘密情報の可能性: APIキー/トークンをファイルや出力から除去してから再実行してください。");
    }
    if !report.inspection_passed {
        hints.push("検査不合格: 変更内容を確認し、必要なら `hako-guard undo --workspace <DIR>` で復元できます。");
    }
    if hints.is_empty() {
        return;
    }
    println!("ヒント:");
    for hint in hints {
        println!("  - {}", hint);
    }
}

fn cmd_init(args: &[String]) -> Result<(), i32> {
    let mut dir = PathBuf::from(".");
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" if i + 1 < args.len() => {
                dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            other if other.starts_with("--dir=") => {
                dir = PathBuf::from(other.trim_start_matches("--dir="));
                i += 1;
            }
            other => {
                eprintln!("不明な引数です: {}", other);
                return Err(2);
            }
        }
    }

    match config::init_layout(&dir, force) {
        Ok(created) => {
            println!("初期化が完了しました。");
            for path in created {
                println!("  - {}", path.display());
            }
            println!("次の確認: hako-guard doctor --dir {}", dir.display());
            Ok(())
        }
        Err(err) => {
            eprintln!("初期化に失敗しました: {}", err);
            Err(1)
        }
    }
}

fn cmd_doctor(args: &[String]) -> Result<(), i32> {
    let mut dir = PathBuf::from(".");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" if i + 1 < args.len() => {
                dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other if other.starts_with("--dir=") => {
                dir = PathBuf::from(other.trim_start_matches("--dir="));
                i += 1;
            }
            other => {
                eprintln!("不明な引数です: {}", other);
                return Err(2);
            }
        }
    }

    let report = config::doctor(&dir);
    print!("{}", config::render_doctor_report(&report));
    if report.has_error() {
        Err(1)
    } else {
        Ok(())
    }
}

fn cmd_support_bundle(args: &[String]) -> Result<(), i32> {
    let mut workspace = PathBuf::from("./demo-box");
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            a if a.starts_with("--workspace=") => {
                workspace = PathBuf::from(a.trim_start_matches("--workspace="));
                i += 1;
            }
            "--out" if i + 1 < args.len() => {
                out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            a if a.starts_with("--out=") => {
                out = Some(PathBuf::from(a.trim_start_matches("--out=")));
                i += 1;
            }
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            a if a.starts_with('-') => {
                eprintln!("不明な引数です: {}", a);
                eprintln!("ヒント: `hako-guard support-bundle --workspace <DIR> [--out <FILE>]` を確認してください。");
                return Err(2);
            }
            _ => {
                workspace = PathBuf::from(&args[i]);
                i += 1;
            }
        }
    }
    let bundle = hako_guard::support::generate_support_bundle(&workspace);
    if let Some(path) = out {
        if let Err(err) = hako_guard::support::write_bundle_safely(&path, &bundle.json) {
            eprintln!("サポートバンドルの出力に失敗しました: {}", err);
            eprintln!("ヒント: 出力先パスが既存の通常ファイルか新規ファイルであること、シンボリックリンクでないことを確認してください。");
            return Err(1);
        }
        println!("サポートバンドルを書き出しました: {}", path.display());
        println!("注意: 秘密情報はマスクされていますが、共有前に内容を確認してください。");
    } else {
        print!("{}", bundle.json);
    }
    Ok(())
}

fn parse_file_args(args: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" if i + 1 < args.len() => {
                files.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if other.starts_with("--file=") => {
                files.push(PathBuf::from(other.trim_start_matches("--file=")));
                i += 1;
            }
            "--dry-run" => {
                i += 1;
            }
            "--workspace" if i + 1 < args.len() => {
                // consumed by caller when parsing --workspace
                i += 2;
            }
            other if other.starts_with("--workspace=") => {
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    files
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn get_opt(args: &[String], name: &str) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            return Some(PathBuf::from(&args[i + 1]));
        }
        if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            return Some(PathBuf::from(v));
        }
        i += 1;
    }
    None
}

fn resolve_snapshot_target(id_or_dir: &str, workspace_hint: Option<&PathBuf>) -> PathBuf {
    let p = PathBuf::from(id_or_dir);
    if p.exists() {
        return p;
    }
    if let Some(ws) = workspace_hint {
        let root = resolve_snapshot_root(ws);
        let cand = root.join(id_or_dir);
        if cand.exists() {
            return cand;
        }
    }
    p
}

fn cmd_snapshot_diff(args: &[String]) {
    if args.is_empty() {
        eprintln!("使い方: hako-guard snapshot diff <SNAPSHOT_ID_OR_DIR> --workspace <DIR> --file <REL_PATH> [...]");
        process::exit(1);
    }
    let snap_arg = &args[0];
    let workspace = get_opt(args, "--workspace");
    let files = parse_file_args(&args[1..]);
    let ws = workspace.unwrap_or_else(|| PathBuf::from("./demo-box"));
    let snap_dir = resolve_snapshot_target(snap_arg, Some(&ws));
    if files.is_empty() {
        match snapshot::diff_workspace_against_snapshot(&snap_dir, &ws) {
            Ok(diff) => print_diff(&diff),
            Err(err) => {
                eprintln!("差分の確認に失敗しました: {}", err);
                process::exit(1);
            }
        }
    } else {
        match snapshot::diff_files(&snap_dir, &ws, &files) {
            Ok(previews) => print_file_previews(&previews),
            Err(err) => {
                eprintln!("差分の確認に失敗しました: {}", err);
                process::exit(1);
            }
        }
    }
}

fn cmd_snapshot_restore(args: &[String]) {
    if args.is_empty() {
        eprintln!("使い方: hako-guard snapshot restore <SNAPSHOT_ID_OR_DIR> --workspace <DIR> --file <REL_PATH> [...] [--dry-run]");
        process::exit(1);
    }
    let snap_arg = &args[0];
    let workspace = get_opt(args, "--workspace");
    let files = parse_file_args(&args[1..]);
    let dry_run = has_flag(args, "--dry-run");
    let ws = workspace.unwrap_or_else(|| PathBuf::from("./demo-box"));
    let snap_dir = resolve_snapshot_target(snap_arg, Some(&ws));
    if files.is_empty() {
        if dry_run {
            eprintln!("--dry-run は --file 指定時のみ使用できます。");
            process::exit(1);
        }
        match snapshot::restore_snapshot(&snap_dir, &ws) {
            Ok(n) => println!("完全復元完了: {} 件", n),
            Err(err) => {
                eprintln!("復元に失敗しました: {}", err);
                process::exit(1);
            }
        }
    } else {
        match snapshot::restore_files(&snap_dir, &ws, &files, dry_run) {
            Ok(result) => print_restore_files_result(&result, dry_run),
            Err(err) => {
                eprintln!("復元に失敗しました: {}", err);
                process::exit(1);
            }
        }
    }
}

fn print_file_previews(previews: &[snapshot::FileDiffPreview]) {
    for p in previews {
        let status = match p.status {
            snapshot::FileDiffStatus::Added => "added",
            snapshot::FileDiffStatus::Modified => "modified",
            snapshot::FileDiffStatus::Deleted => "deleted",
            snapshot::FileDiffStatus::Unchanged => "unchanged",
            snapshot::FileDiffStatus::Binary => "binary",
            snapshot::FileDiffStatus::TooLarge => "too_large",
        };
        println!("=== {} ({}) ===", p.path.display(), status);
        if !p.unified.is_empty() {
            print!("{}", p.unified);
            if !p.unified.ends_with('\n') {
                println!();
            }
        }
    }
}

fn print_restore_files_result(result: &snapshot::RestoreFilesResult, dry_run: bool) {
    let mode = if dry_run { "dry-run" } else { "applied" };
    println!(
        "個別復元({}): restored={} deleted={} unchanged={}",
        mode,
        result.restored.len(),
        result.deleted.len(),
        result.unchanged.len()
    );
    for p in &result.restored {
        println!("  restore: {}", p.display());
    }
    for p in &result.deleted {
        println!("  delete:  {}", p.display());
    }
    for p in &result.unchanged {
        println!("  skip:    {}", p.display());
    }
}

fn cmd_check(args: &[String]) -> Result<(), i32> {
    let mut workspace = PathBuf::from(".");
    let mut preset = guard::SafetyPreset::WorkspaceOnly;
    let mut path: Option<String> = None;
    let mut command: Option<String> = None;
    let mut text: Option<String> = None;
    let mut profile = guard::CommandAllowlistProfile::default_profile();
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
            "--profile" if i + 1 < args.len() => {
                profile = match guard::CommandAllowlistProfile::parse_name(&args[i + 1]) {
                    Some(p) => p,
                    None => {
                        eprintln!(
                            "不明な許可リストプロファイルです: {} (strict|standard|permissive)",
                            args[i + 1]
                        );
                        return Err(2);
                    }
                };
                i += 2;
            }
            a if a.starts_with("--profile=") => {
                let raw = a.trim_start_matches("--profile=");
                profile = match guard::CommandAllowlistProfile::parse_name(raw) {
                    Some(p) => p,
                    None => {
                        eprintln!(
                            "不明な許可リストプロファイルです: {} (strict|standard|permissive)",
                            raw
                        );
                        return Err(2);
                    }
                };
                i += 1;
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
        let res = guard::simulate_command_with_profile(&cmd, profile);
        if json {
            let pat = match &res.pattern {
                Some(v) => json_str(v),
                None => "null".to_string(),
            };
            println!(
                "{{\"kind\":\"command\",\"allowed\":{},\"profile\":{},\"reason\":{},\"pattern\":{},\"hint\":{},\"target\":{}}}",
                if res.allowed { "true" } else { "false" },
                json_str(profile.as_str()),
                json_str(&res.reason),
                pat,
                json_str(&res.hint),
                json_str(&cmd)
            );
        } else if res.allowed {
            println!("ALLOW command");
            println!("プロファイル: {}", profile.as_str());
            println!("理由: {}", res.reason);
            println!("次の一手: {}", res.hint);
        } else {
            println!("DENY command");
            println!("プロファイル: {}", profile.as_str());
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

fn cmd_snapshot_verify(args: &[String]) -> Result<(), i32> {
    let mut workspace = PathBuf::from("./demo-box");
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => {
                if target.is_none() {
                    target = Some(other.to_string());
                }
                i += 1;
            }
        }
    }
    let snap_root = resolve_snapshot_root(&workspace);
    let targets: Vec<PathBuf> = if let Some(t) = target {
        let p = PathBuf::from(&t);
        if p.exists() {
            vec![p]
        } else {
            vec![snap_root.join(t)]
        }
    } else {
        match snapshot::list_snapshots(&snap_root) {
            Ok(list) => list.into_iter().map(|r| r.path).collect(),
            Err(err) => {
                eprintln!("スナップショット一覧の取得に失敗しました: {}", err);
                return Err(1);
            }
        }
    };
    if targets.is_empty() {
        println!("検証対象のスナップショットはありません。");
        return Ok(());
    }
    let mut any_bad = false;
    for dir in targets {
        match snapshot::verify_snapshot(&dir) {
            Ok(report) => {
                if report.legacy {
                    println!("{}: LEGACY (manifestなし / 未検証)", report.snapshot_id);
                } else if report.ok {
                    println!("{}: OK", report.snapshot_id);
                } else {
                    any_bad = true;
                    println!(
                        "{}: NG ({} issues)",
                        report.snapshot_id,
                        report.issues.len()
                    );
                    for issue in &report.issues {
                        println!("  - {} {} {}", issue.kind, issue.path, issue.detail);
                    }
                }
            }
            Err(err) => {
                any_bad = true;
                eprintln!("{}: 検証エラー: {}", dir.display(), err);
            }
        }
    }
    if any_bad {
        Err(2)
    } else {
        Ok(())
    }
}

fn cmd_snapshot_prune(args: &[String]) -> Result<(), i32> {
    let mut workspace = PathBuf::from("./demo-box");
    let mut max_bytes: Option<u64> = None;
    let mut keep_min: usize = 1;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--max-bytes" if i + 1 < args.len() => {
                max_bytes = Some(args[i + 1].parse::<u64>().map_err(|_| {
                    eprintln!("--max-bytes にはバイト数（整数）を指定してください。");
                    2
                })?);
                i += 2;
            }
            "--keep-min" if i + 1 < args.len() => {
                keep_min = args[i + 1].parse::<usize>().map_err(|_| {
                    eprintln!("--keep-min には整数を指定してください。");
                    2
                })?;
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                // allow positional workspace/root for convenience
                if !other.starts_with("--")
                    && workspace.as_path() == std::path::Path::new("./demo-box")
                {
                    workspace = PathBuf::from(other);
                } else {
                    eprintln!("不明な引数です: {other}");
                    return Err(2);
                }
                i += 1;
            }
        }
    }
    let max_bytes = match max_bytes {
        Some(v) => v,
        None => {
            eprintln!("--max-bytes を指定してください。");
            return Err(2);
        }
    };
    let snap_root = resolve_snapshot_root(&workspace);
    match snapshot::prune_snapshots_by_bytes(&snap_root, max_bytes, keep_min, dry_run) {
        Ok(report) => {
            if dry_run {
                println!(
                    "ドライラン: 削除対象 {} 件 / 解放見込み {} bytes",
                    report.removed_ids.len(),
                    report.freed_bytes
                );
            } else {
                println!(
                    "プルーニング完了: 削除 {} 件 / 解放 {} bytes",
                    report.removed_ids.len(),
                    report.freed_bytes
                );
            }
            println!(
                "before={} bytes after={} bytes",
                report.total_bytes_before, report.total_bytes_after
            );
            for id in &report.removed_ids {
                println!("  remove: {}", id);
            }
            for id in &report.kept_ids {
                println!("  keep:   {}", id);
            }
            Ok(())
        }
        Err(err) => {
            eprintln!("プルーニングに失敗しました: {}", err);
            Err(1)
        }
    }
}

fn print_verify_report(report: &audit::VerifyReport) {
    if report.ok {
        println!("監査ログ検証: OK");
    } else {
        println!("監査ログ検証: NG");
    }
    println!("確認した行数: {}", report.checked_lines);
    println!("ハッシュ付き行数: {}", report.hashed_lines);
    println!("レガシー行数(ハッシュなし): {}", report.legacy_lines);
    println!("問題件数: {}", report.issues.len());
    for issue in &report.issues {
        println!("---");
        println!("行: {}", issue.line);
        println!("種別: {}", issue.kind.as_str());
        println!("内容: {}", issue.message);
        if let Some(expected) = &issue.expected {
            println!("期待値: {}", expected);
        }
        if let Some(actual) = &issue.actual {
            println!("実測値: {}", actual);
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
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

fn json_opt_string(v: &Option<String>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn print_verify_report_json(report: &audit::VerifyReport) {
    println!("{{");
    println!("  \"ok\": {},", if report.ok { "true" } else { "false" });
    println!("  \"checked_lines\": {},", report.checked_lines);
    println!("  \"hashed_lines\": {},", report.hashed_lines);
    println!("  \"legacy_lines\": {},", report.legacy_lines);
    println!("  \"issues\": [");
    for (i, issue) in report.issues.iter().enumerate() {
        let comma = if i + 1 == report.issues.len() {
            ""
        } else {
            ","
        };
        println!("    {{");
        println!("      \"line\": {},", issue.line);
        println!("      \"kind\": {},", json_escape(issue.kind.as_str()));
        println!("      \"message\": {},", json_escape(&issue.message));
        println!("      \"expected\": {},", json_opt_string(&issue.expected));
        println!("      \"actual\": {}", json_opt_string(&issue.actual));
        println!("    }}{}", comma);
    }
    println!("  ]");
    println!("}}");
}

fn print_usage() {
    let _lang = env::var("HAKO_GUARD_LANG").unwrap_or_else(|_| "ja".to_string());
    println!("hako-guard — 非エンジニア向けローカル外部ガバナー (MVP)");
    println!("使い方:");
    println!("  hako-guard status [--workspace <DIR>]         # 状態の要約を表示");
    println!("  hako-guard undo [--workspace <DIR>]           # 最新スナップショットへ安全に戻す");
    println!("  hako-guard serve --workspace <DIR> --port <PORT>");
    println!("  hako-guard snapshot <WORKSPACE_DIR>");
    println!("  hako-guard restore <SNAPSHOT_DIR> <WORKSPACE_DIR>");
    println!("  hako-guard restore <SNAPSHOT_DIR> <WORKSPACE_DIR> --file <REL_PATH> [--file <REL_PATH> ...] [--dry-run]");
    println!("  hako-guard snapshots <WORKSPACE_DIR>");
    println!("  hako-guard diff <SNAPSHOT_DIR> <WORKSPACE_DIR> [--file <REL_PATH> ...]");
    println!(
        "  hako-guard snapshot diff <SNAPSHOT_ID_OR_DIR> --workspace <DIR> --file <REL_PATH> [...]"
    );
    println!("  hako-guard snapshot restore <SNAPSHOT_ID_OR_DIR> --workspace <DIR> --file <REL_PATH> [...] [--dry-run]");
    println!("  hako-guard snapshot verify [<SNAPSHOT_ID_OR_DIR>] [--workspace <DIR>]");
    println!(
        "  hako-guard snapshot prune [<WORKSPACE_DIR>] --max-bytes <N> [--keep-min N] [--dry-run]"
    );
    println!("  hako-guard log [--limit N] [--file <AUDIT_JSONL>]");
    println!("  hako-guard log verify [--file <AUDIT_JSONL>] [--json]");
    println!("  hako-guard run [--workspace <DIR>] [--timeout <SECS>] [--auto-rollback] [--max-output-bytes <N>] [--allow-env <KEY>]... -- <CMD> [ARGS...]");
    println!("  hako-guard budget status [--workspace <DIR>] [--file <STATE>] [--warn-pct N] [--critical-pct N] [--json]");
    println!("  hako-guard check [--workspace <DIR>] [--preset readonly|workspace|external] [--profile strict|standard|permissive] (--path <PATH> | --cmd <COMMAND> | --text <TEXT>) [--json]");
    println!("  hako-guard support-bundle [--workspace <DIR>] [--out <FILE>]  # 診断情報を秘密マスクして出力");
    println!("  hako-guard init [--dir <PATH>] [--force]");
    println!("  hako-guard doctor [--dir <PATH>]");
    println!();
    println!("ヒント:");
    println!("  - まず `status` で状態を確認し、問題があれば `undo` で直前の状態に戻せます。");
    println!("  - ブラウザUI: `serve --workspace ./demo-box --port 18420`");
    println!("  - 表示言語: 既定は日本語（--lang ja / HAKO_GUARD_LANG=ja）");
}

fn cmd_budget(args: &[String]) -> Result<(), i32> {
    if args.is_empty() {
        eprintln!("使い方: hako-guard budget status [--workspace <DIR>] [--file <STATE>] [--warn-pct N] [--critical-pct N] [--json]");
        return Err(2);
    }
    match args[0].as_str() {
        "status" => cmd_budget_status(&args[1..]),
        other => {
            eprintln!("不明な budget サブコマンドです: {}", other);
            Err(2)
        }
    }
}

fn cmd_budget_status(args: &[String]) -> Result<(), i32> {
    let mut workspace: Option<PathBuf> = None;
    let mut file: Option<PathBuf> = None;
    let mut json = false;
    let mut warn_pct: u32 = 80;
    let mut critical_pct: u32 = 95;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--file" if i + 1 < args.len() => {
                file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--warn-pct" if i + 1 < args.len() => {
                warn_pct = args[i + 1].parse::<u32>().map_err(|_| {
                    eprintln!("--warn-pct には 0-100 の整数を指定してください。");
                    2
                })?;
                i += 2;
            }
            "--critical-pct" if i + 1 < args.len() => {
                critical_pct = args[i + 1].parse::<u32>().map_err(|_| {
                    eprintln!("--critical-pct には 0-100 の整数を指定してください。");
                    2
                })?;
                i += 2;
            }
            other => {
                eprintln!("不明な引数です: {}", other);
                return Err(2);
            }
        }
    }
    if warn_pct > 100 || critical_pct > 100 {
        eprintln!("--warn-pct/--critical-pct は 0-100 の範囲で指定してください。");
        return Err(2);
    }
    let budget_path = file.unwrap_or_else(|| {
        workspace
            .as_ref()
            .map(|ws| ws.join(".hako-budget.state"))
            .unwrap_or_else(|| PathBuf::from(".hako-budget.state"))
    });
    let guard = budget::BudgetGuard::load_or_new(&budget_path, 20, 500);
    let summary = guard.summary_with_thresholds(budget::BudgetThresholds {
        warn_pct,
        critical_pct,
    });

    if json {
        println!("{{");
        println!("  \"date_key\": \"{}\",", summary.date_key);
        println!("  \"runs_used\": {},", summary.runs_used);
        println!("  \"daily_run_limit\": {},", summary.daily_run_limit);
        println!("  \"runs_remaining\": {},", summary.runs_remaining);
        println!("  \"yen_used\": {},", summary.yen_used);
        println!("  \"daily_yen_limit\": {},", summary.daily_yen_limit);
        println!("  \"yen_remaining\": {},", summary.yen_remaining);
        println!("  \"run_usage_pct\": {},", summary.run_usage_pct);
        println!("  \"yen_usage_pct\": {},", summary.yen_usage_pct);
        println!("  \"usage_pct\": {},", summary.usage_pct);
        println!("  \"alert_level\": \"{}\",", summary.level.as_str());
        println!("  \"warn_pct\": {},", summary.warn_pct);
        println!("  \"critical_pct\": {},", summary.critical_pct);
        println!(
            "  \"estimated_runs_remaining\": {}",
            summary.estimated_runs_remaining
        );
        println!("}}");
    } else {
        let level_ja = match summary.level {
            budget::BudgetAlertLevel::Ok => "OK（安全圏）",
            budget::BudgetAlertLevel::Warn => "警告（ソフト上限接近）",
            budget::BudgetAlertLevel::Critical => "危険（ハードキャップ接近）",
            budget::BudgetAlertLevel::Exceeded => "超過（ハードキャップ到達/超過）",
        };
        println!("予算サマリー ({})", summary.date_key);
        println!("  状態: {} [{}]", level_ja, summary.level.as_str());
        println!(
            "  実行回数: {}/{} (残り {}, 使用率 {}%)",
            summary.runs_used,
            summary.daily_run_limit,
            summary.runs_remaining,
            summary.run_usage_pct
        );
        println!(
            "  予算(円): {}/{} (残り {}, 使用率 {}%)",
            summary.yen_used, summary.daily_yen_limit, summary.yen_remaining, summary.yen_usage_pct
        );
        println!(
            "  使用率(最大): {}% (warn>={}%, critical>={}%)",
            summary.usage_pct, summary.warn_pct, summary.critical_pct
        );
        let est = if summary.estimated_runs_remaining == u32::MAX {
            "制限なし".to_string()
        } else {
            summary.estimated_runs_remaining.to_string()
        };
        println!("  推定残り実行可能回数: {}", est);
        if summary.level == budget::BudgetAlertLevel::Exceeded {
            println!("  警告: 予算のハードキャップに達しているため、追加実行はブロックされます。");
        } else if summary.level == budget::BudgetAlertLevel::Critical {
            println!("  警告: ハードキャップに接近しています。実行前に残量を確認してください。");
        }
    }

    if summary.level == budget::BudgetAlertLevel::Exceeded {
        return Err(3);
    }
    Ok(())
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
