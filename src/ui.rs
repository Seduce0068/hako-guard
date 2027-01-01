use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;

use crate::budget::BudgetGuard;
use crate::guard::PolicyGuard;

/// ローカル外部ガバナー用の最小 HTML を生成する（外部 CDN ゼロ・.innerHTML 不使用）。
pub fn render_dashboard_html(guard: &PolicyGuard, budget: &BudgetGuard) -> String {
    let ws = escape_html(&guard.workspace_root().display().to_string());
    let estop_label = if guard.is_estop_active() {
        "緊急停止中"
    } else {
        "待機中（安全ガード有効）"
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>hako-guard — ローカル外部ガバナー</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 840px; margin: 24px auto; padding: 0 16px; background: #f8fafc; color: #0f172a; }}
.bar {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }}
.btn-stop {{ background: #dc2626; color: #fff; border: 0; padding: 10px 16px; border-radius: 8px; font-weight: 700; }}
.btn-undo {{ background: #0f172a; color: #fff; border: 0; padding: 10px 16px; border-radius: 8px; font-weight: 700; }}
.card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; margin-top: 16px; }}
.board {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-top: 16px; }}
.meta {{ font-size: 0.9rem; color: #475569; }}
</style>
</head>
<body>
<div class="bar">
  <div>
    <h1>hako-guard</h1>
    <div class="meta">状態: {estop_label} / 対象フォルダ: {ws}</div>
  </div>
  <div>
    <button class="btn-stop" type="button">緊急停止</button>
    <button class="btn-undo" type="button">作業前へ完全復元</button>
  </div>
</div>

<div class="card">
  <h2>安全レベル（用途プリセット）</h2>
  <p class="meta">本日の残り: あと {runs} 回 / 残り上限 {yen} 円（エラー時は減りません）</p>
  <details>
    <summary>いま守られている 4 つの安全ルールを見る</summary>
    <ul>
      <li>選んだ作業フォルダの外は読み書きしません</li>
      <li>ファイルの直接削除をブロックします</li>
      <li>外部への自動送信をブロックします</li>
      <li>パスワードや API キーなどの秘密情報を遮断します</li>
    </ul>
  </details>
</div>

<div class="board">
  <div class="card"><h3>作業中</h3><p class="meta">実行中のタスクはありません</p></div>
  <div class="card"><h3>別の AI が確認中</h3><p class="meta">確認待ちはありません</p></div>
  <div class="card"><h3>あなたの確認待ち</h3><p class="meta">完了したタスクはありません</p></div>
</div>
</body>
</html>"#,
        estop_label = estop_label,
        ws = ws,
        runs = budget.remaining_runs(),
        yen = budget.remaining_yen(),
    )
}

pub fn serve_local(workspace: &Path, port: u16) -> std::io::Result<()> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)?;
    let guard = PolicyGuard::new(workspace, crate::guard::SafetyPreset::WorkspaceOnly);
    let budget = BudgetGuard::new(20, 500);
    println!("hako-guard ローカル UI 起動: http://{}", addr);

    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let body = render_dashboard_html(&guard, &budget);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'self'; style-src 'unsafe-inline'\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    }
    Ok(())
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::SafetyPreset;

    #[test]
    fn renders_escaped_local_dashboard() {
        let guard = PolicyGuard::new("/tmp/<box>", SafetyPreset::WorkspaceOnly);
        let budget = BudgetGuard::new(10, 300);
        let html = render_dashboard_html(&guard, &budget);
        assert!(html.contains("&lt;box&gt;"));
        assert!(html.contains("緊急停止"));
        assert!(html.contains("作業前へ完全復元"));
    }
}
