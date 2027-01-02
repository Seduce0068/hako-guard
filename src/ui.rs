//! ローカルループバック向けの最小 HTTP UI サーバ。

use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::budget::BudgetGuard;
use crate::escape_hatch::{
    RecoveryChoice, RecoveryHandler, RecoveryState, TaskWatchdog, WatchdogState,
    DEFAULT_TIMEOUT_SECS,
};
use crate::guard::{ActionKind, GuardDecision, PolicyGuard, SafetyPreset};
use crate::inspector::{
    ExecutionArtifact, FileChange, InspectionReport, InspectionVerdict, LocalHeuristicInspector,
    ReadOnlyInspector,
};
use crate::snapshot;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// `BUDGET_STATE_FILE_NAME` 定数。
pub const BUDGET_STATE_FILE_NAME: &str = ".hako-budget.state";
const INSPECTOR_ID: &str = "local-inspector";
const DEFAULT_EXECUTOR_ID: &str = "workspace-executor";

const HTML_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const API_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

#[derive(Debug, Clone, PartialEq, Eq)]
/// `BoardState` 構造体。
pub struct BoardState {
    pub working: String,
    pub reviewing: String,
    pub waiting_user: String,
}

impl Default for BoardState {
    fn default() -> Self {
        Self {
            working: "実行中のタスクはありません".to_string(),
            reviewing: "確認待ちはありません".to_string(),
            waiting_user: "完了したタスクはありません".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
/// `AppState` 構造体。
pub struct AppState {
    pub guard: PolicyGuard,
    pub budget: BudgetGuard,
    pub latest_snapshot: Option<PathBuf>,
    pub board: BoardState,
    pub watchdog: TaskWatchdog,
    pub recovery: RecoveryHandler,
    pub last_inspector_summary: Option<String>,
    pub last_inspector_verdict: Option<InspectionVerdict>,
}

impl AppState {
    /// `new` を処理する。
    pub fn new(workspace: &Path) -> Self {
        let guard = PolicyGuard::new(workspace, SafetyPreset::WorkspaceOnly);
        let budget = BudgetGuard::load_or_new(
            &guard.workspace_root().join(BUDGET_STATE_FILE_NAME),
            20,
            500,
        );
        let latest_snapshot = find_latest_snapshot(guard.workspace_root());
        Self {
            guard,
            budget,
            latest_snapshot,
            board: BoardState::default(),
            watchdog: TaskWatchdog::new(DEFAULT_TIMEOUT_SECS),
            recovery: RecoveryHandler::new(),
            last_inspector_summary: None,
            last_inspector_verdict: None,
        }
    }
}

/// `SharedState` 型。
pub type SharedState = Arc<Mutex<AppState>>;

/// `new_shared_state` を処理する。
pub fn new_shared_state(workspace: &Path) -> SharedState {
    Arc::new(Mutex::new(AppState::new(workspace)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `HttpRequest` 構造体。
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpRequest {
    /// `header` を処理する。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// `HttpResponse` 構造体。
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
    pub headers: Vec<(&'static str, &'static str)>,
}

fn common_security_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        (
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ]
}

impl HttpResponse {
    fn json(status: u16, body: String) -> Self {
        let mut headers = common_security_headers();
        headers.push(("Content-Security-Policy", API_CONTENT_SECURITY_POLICY));
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body,
            headers,
        }
    }

    fn html(body: String) -> Self {
        let mut headers = common_security_headers();
        headers.push(("Content-Security-Policy", HTML_CONTENT_SECURITY_POLICY));
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body,
            headers,
        }
    }

    fn error(status: u16, message: &str) -> Self {
        Self::json(status, error_json(message))
    }

    fn to_http_bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            status_reason(self.status),
            self.content_type,
            self.body.len()
        );
        for (name, value) in &self.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(self.body.as_bytes());
        bytes
    }
}

/// ローカル外部ガバナー用の最小 HTML を生成する（外部 CDN ゼロ・.innerHTML 不使用）。
pub fn render_dashboard_html(guard: &PolicyGuard, budget: &BudgetGuard) -> String {
    let board = BoardState::default();
    render_dashboard_values(DashboardView {
        guard,
        budget,
        board: &board,
        latest_snapshot: None,
        estop: guard.is_estop_active(),
        watchdog_label: "見守り中（問題ありません）",
        recovery_label: "通常どおり",
        inspector_summary: None,
    })
}

struct DashboardView<'a> {
    guard: &'a PolicyGuard,
    budget: &'a BudgetGuard,
    board: &'a BoardState,
    latest_snapshot: Option<&'a Path>,
    estop: bool,
    watchdog_label: &'a str,
    recovery_label: &'a str,
    inspector_summary: Option<&'a str>,
}

fn render_dashboard_values(view: DashboardView<'_>) -> String {
    let guard = view.guard;
    let budget = view.budget;
    let board = view.board;
    let ws = escape_html(&guard.workspace_root().display().to_string());
    let estop_label = if view.estop {
        "緊急停止中"
    } else {
        "待機中（安全ガード有効）"
    };
    let latest_label = view
        .latest_snapshot
        .map(|path| escape_html(&path.display().to_string()))
        .unwrap_or_else(|| "まだありません".to_string());
    let template = r#"<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>hako-guard — ローカル外部ガバナー</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 840px; margin: 24px auto; padding: 0 16px; background: #f8fafc; color: #0f172a; }
.bar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.btn-stop { background: #dc2626; color: #fff; border: 0; padding: 10px 16px; border-radius: 8px; font-weight: 700; }
.btn-undo { background: #0f172a; color: #fff; border: 0; padding: 10px 16px; border-radius: 8px; font-weight: 700; }
.btn-preset { background: #e2e8f0; color: #0f172a; border: 0; padding: 8px 12px; border-radius: 8px; font-weight: 700; }
.btn-recover { background: #fef3c7; color: #78350f; border: 0; padding: 8px 12px; border-radius: 8px; font-weight: 700; }
.btn-inspect { background: #0f766e; color: #fff; border: 0; padding: 10px 16px; border-radius: 8px; font-weight: 700; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; margin-top: 16px; }
.board { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-top: 16px; }
.meta { font-size: 0.9rem; color: #475569; }
.status { margin-top: 12px; min-height: 1.2em; }
.status.error { color: #b91c1c; font-weight: 700; }
.preset-row { display: flex; gap: 8px; flex-wrap: wrap; margin: 8px 0; }
.progress { width: 100%; height: 14px; }
.summary-box { white-space: pre-line; background: #f1f5f9; border-radius: 8px; padding: 10px; font-family: system-ui, sans-serif; }
</style>
</head>
<body>
<div class="bar">
  <div>
    <h1>hako-guard</h1>
    <div class="meta">状態: <span id="estop-state">__ESTOP_LABEL__</span> / 対象フォルダ: __WORKSPACE__</div>
  </div>
  <div>
    <button class="btn-stop" id="estop-btn" type="button">緊急停止</button>
    <button class="btn-undo" id="restore-btn" type="button">作業前へ完全復元</button>
  </div>
</div>
<div id="api-status" class="meta status" role="status" aria-live="polite"></div>

<div class="card">
  <h2>安全レベル（用途プリセット）</h2>
  <p class="meta">現在: <span id="current-preset">__CURRENT_PRESET__</span></p>
  <div class="preset-row">
    <button class="btn-preset" type="button" data-preset="read_only">読むだけ</button>
    <button class="btn-preset" type="button" data-preset="workspace_only">フォルダ内だけ</button>
    <button class="btn-preset" type="button" data-preset="external_with_confirm">確認付き外部送信</button>
  </div>
  <p class="meta">直近の復元ポイント: <span id="latest-snapshot">__LATEST__</span></p>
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

<div class="card">
  <h2>今日の利用枠と見守り</h2>
  <p class="meta">今日の残り回数: <span id="remaining-runs">__RUNS__</span> / <span id="daily-run-limit">__RUN_LIMIT__</span> 回</p>
  <progress class="progress" id="budget-runs-bar" max="__RUN_LIMIT_MAX__" value="__RUNS__"></progress>
  <p class="meta">今日の残り金額: <span id="remaining-yen">__YEN__</span> / <span id="daily-yen-limit">__YEN_LIMIT__</span> 円</p>
  <progress class="progress" id="budget-yen-bar" max="__YEN_LIMIT_MAX__" value="__YEN__"></progress>
  <p class="meta">見守り状態: <span id="watchdog-state">__WATCHDOG__</span></p>
  <p class="meta">いまの状態: <span id="recovery-state">__RECOVERY__</span></p>
  <div class="preset-row">
    <button class="btn-recover" type="button" data-recovery="retry">やり直す</button>
    <button class="btn-recover" type="button" data-recovery="change_instruction">指示を変える</button>
    <button class="btn-recover" type="button" data-recovery="restore_and_exit">元に戻して終了</button>
  </div>
</div>

<div class="card">
  <h2>変更の確認レポート</h2>
  <p class="meta">最後に確認した変更の要約（3行）:</p>
  <p class="summary-box" id="inspector-summary">__INSPECTOR_SUMMARY__</p>
  <button class="btn-inspect" id="inspect-btn" type="button">変更を確認する</button>
</div>

<div class="board">
  <div class="card"><h3>作業中</h3><p class="meta" id="board-working">__BOARD_WORKING__</p></div>
  <div class="card"><h3>別の AI が確認中</h3><p class="meta" id="board-reviewing">__BOARD_REVIEWING__</p></div>
  <div class="card"><h3>あなたの確認待ち</h3><p class="meta" id="board-waiting">__BOARD_WAITING__</p></div>
</div>

<script>
(function () {
  "use strict";
  var presetLabels = {
    read_only: "読むだけ",
    workspace_only: "フォルダ内だけ",
    external_with_confirm: "確認付き外部送信"
  };
  var recoveryLabels = {
    active: "通常どおり",
    auto_paused: "選んでください（やり直す / 指示を変える / 元に戻して終了）",
    resumed: "やり直しています",
    awaiting_instruction: "新しい指示を待っています",
    restored_and_exited: "元に戻して終了しました"
  };
  function byId(id) {
    return document.getElementById(id);
  }
  function setText(id, value) {
    var el = byId(id);
    if (el) {
      el.textContent = value;
    }
  }
  function updateProgress(id, remaining, limit) {
    var el = byId(id);
    if (!el || typeof remaining !== "number" || typeof limit !== "number") {
      return;
    }
    el.max = limit > 0 ? limit : 1;
    el.value = remaining;
  }
  function showStatus(message, isError) {
    var el = byId("api-status");
    if (!el) {
      return;
    }
    el.textContent = message;
    el.className = isError ? "meta status error" : "meta status";
  }
  function applyState(state) {
    if (!state || typeof state !== "object") {
      return;
    }
    setText("estop-state", state.estop ? "緊急停止中" : "待機中（安全ガード有効）");
    setText("current-preset", presetLabels[state.preset] || String(state.preset || ""));
    if (typeof state.remaining_runs === "number") {
      setText("remaining-runs", String(state.remaining_runs));
      updateProgress("budget-runs-bar", state.remaining_runs, state.daily_run_limit);
    }
    if (typeof state.remaining_yen === "number") {
      setText("remaining-yen", String(state.remaining_yen));
      updateProgress("budget-yen-bar", state.remaining_yen, state.daily_yen_limit);
    }
    if (typeof state.daily_run_limit === "number") {
      setText("daily-run-limit", String(state.daily_run_limit));
    }
    if (typeof state.daily_yen_limit === "number") {
      setText("daily-yen-limit", String(state.daily_yen_limit));
    }
    setText("watchdog-state", state.watchdog_state === "auto_paused" ? "応答がないため一時停止中" : "見守り中（問題ありません）");
    setText("recovery-state", recoveryLabels[state.recovery_state] || String(state.recovery_state || ""));
    setText("inspector-summary", state.inspector_summary ? String(state.inspector_summary) : "まだ確認していません");
    setText("latest-snapshot", state.latest_snapshot ? String(state.latest_snapshot) : "まだありません");
    if (state.board && typeof state.board === "object") {
      setText("board-working", state.board.working || "");
      setText("board-reviewing", state.board.reviewing || "");
      setText("board-waiting", state.board.waiting_user || "");
    }
  }
  function requestJson(method, url, body) {
    var options = { method: method, headers: {} };
    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    return fetch(url, options).then(function (response) {
      return response.json().catch(function () {
        return { ok: false, error: "応答を読み取れませんでした。" };
      }).then(function (data) {
        if (!response.ok && data && data.ok !== false) {
          data.ok = false;
        }
        return data;
      });
    }).catch(function () {
      return { ok: false, error: "サーバーに接続できませんでした。" };
    });
  }
  function refreshState() {
    return requestJson("GET", "/api/state").then(function (state) {
      if (state && state.ok) {
        applyState(state);
      } else {
        showStatus((state && state.error) ? state.error : "状態を取得できませんでした。", true);
      }
    });
  }
  function callAction(method, url, body, successMessage) {
    requestJson(method, url, body).then(function (data) {
      if (data && data.ok) {
        applyState(data);
        showStatus(successMessage, false);
      } else {
        showStatus((data && data.error) ? data.error : "操作に失敗しました。", true);
      }
    });
  }
  var estopBtn = byId("estop-btn");
  if (estopBtn) {
    estopBtn.addEventListener("click", function () {
      callAction("POST", "/api/estop", {}, "緊急停止を切り替えました。");
    });
  }
  var restoreBtn = byId("restore-btn");
  if (restoreBtn) {
    restoreBtn.addEventListener("click", function () {
      callAction("POST", "/api/restore", {}, "作業前の状態へ復元しました。");
    });
  }
  var inspectBtn = byId("inspect-btn");
  if (inspectBtn) {
    inspectBtn.addEventListener("click", function () {
      callAction("POST", "/api/inspect", {}, "変更を確認しました。");
    });
  }
  var presetButtons = document.querySelectorAll("[data-preset]");
  for (var i = 0; i < presetButtons.length; i += 1) {
    presetButtons[i].addEventListener("click", function (event) {
      var preset = event.currentTarget.getAttribute("data-preset");
      callAction("POST", "/api/preset", { preset: preset }, "安全レベルを切り替えました。");
    });
  }
  var recoveryButtons = document.querySelectorAll("[data-recovery]");
  for (var j = 0; j < recoveryButtons.length; j += 1) {
    recoveryButtons[j].addEventListener("click", function (event) {
      var choice = event.currentTarget.getAttribute("data-recovery");
      callAction("POST", "/api/recovery", { choice: choice }, "選んだ方法で再開しました。");
    });
  }
  refreshState();
})();
</script>
</body>
</html>"#;
    template
        .replace("__ESTOP_LABEL__", estop_label)
        .replace("__WORKSPACE__", &ws)
        .replace("__CURRENT_PRESET__", preset_display_label(guard.preset()))
        .replace("__RUNS__", &budget.remaining_runs().to_string())
        .replace("__YEN__", &budget.remaining_yen().to_string())
        .replace("__RUN_LIMIT__", &budget.daily_run_limit().to_string())
        .replace("__YEN_LIMIT__", &budget.daily_yen_limit().to_string())
        .replace(
            "__RUN_LIMIT_MAX__",
            &budget.daily_run_limit().max(1).to_string(),
        )
        .replace(
            "__YEN_LIMIT_MAX__",
            &budget.daily_yen_limit().max(1).to_string(),
        )
        .replace("__WATCHDOG__", &escape_html(view.watchdog_label))
        .replace("__RECOVERY__", &escape_html(view.recovery_label))
        .replace(
            "__INSPECTOR_SUMMARY__",
            &escape_html(view.inspector_summary.unwrap_or("まだ確認していません")),
        )
        .replace("__LATEST__", &latest_label)
        .replace("__BOARD_WORKING__", &escape_html(&board.working))
        .replace("__BOARD_REVIEWING__", &escape_html(&board.reviewing))
        .replace("__BOARD_WAITING__", &escape_html(&board.waiting_user))
}

fn watchdog_display_label(state: &AppState) -> &'static str {
    if state.watchdog.is_auto_paused() {
        "応答がないため一時停止中"
    } else {
        "見守り中（問題ありません）"
    }
}

fn recovery_display_label(state: &AppState) -> &'static str {
    match state.recovery.state() {
        RecoveryState::Active => "通常どおり",
        RecoveryState::AutoPaused => "選んでください（やり直す / 指示を変える / 元に戻して終了）",
        RecoveryState::Resumed => "やり直しています",
        RecoveryState::AwaitingInstruction => "新しい指示を待っています",
        RecoveryState::RestoredAndExited => "元に戻して終了しました",
    }
}

fn render_state_html(state: &AppState) -> String {
    render_dashboard_values(DashboardView {
        guard: &state.guard,
        budget: &state.budget,
        board: &state.board,
        latest_snapshot: state.latest_snapshot.as_deref(),
        estop: state.guard.is_estop_active(),
        watchdog_label: watchdog_display_label(state),
        recovery_label: recovery_display_label(state),
        inspector_summary: state.last_inspector_summary.as_deref(),
    })
}

/// `serve_local` を処理する。
pub fn serve_local(workspace: &Path, port: u16) -> std::io::Result<()> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)?;
    let state = new_shared_state(workspace);
    println!("hako-guard ローカル UI 起動: http://{}", addr);
    serve_accept_loop(listener, state)
}

fn serve_accept_loop(listener: TcpListener, state: SharedState) -> io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let _ = handle_connection(&mut stream, &state);
    }
    Ok(())
}

fn handle_connection(stream: &mut TcpStream, state: &SharedState) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break None;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_HEADER_BYTES && find_subslice(&raw, b"\r\n\r\n").is_none() {
            break None;
        }
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                break None;
            }
            break Some(pos);
        }
    };
    let Some(header_end) = header_end else {
        return write_response(
            stream,
            &HttpResponse::error(400, "リクエストヘッダを読み取れませんでした。"),
        );
    };

    if let Err(message) = validate_header_bytes(&raw[..header_end]) {
        return write_response(stream, &HttpResponse::error(400, message));
    }

    let content_length = match parse_content_length(&raw[..header_end]) {
        Ok(length) => length,
        Err(ContentLengthError::Bad) => {
            return write_response(
                stream,
                &HttpResponse::error(400, "Content-Length が不正です。"),
            );
        }
        Err(ContentLengthError::TooLarge) => {
            return write_response(
                stream,
                &HttpResponse::error(413, "リクエストボディが大きすぎます。"),
            );
        }
    };

    let total = header_end + 4 + content_length;
    while raw.len() < total {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > total {
            return write_response(
                stream,
                &HttpResponse::error(413, "リクエストボディが大きすぎます。"),
            );
        }
    }
    if raw.len() < total {
        return write_response(
            stream,
            &HttpResponse::error(400, "リクエストが途中で切れました。"),
        );
    }
    raw.truncate(total);

    let response = match parse_http_request(&raw) {
        Ok(request) => handle_request(&request, state),
        Err(message) => {
            let status = if message.contains("ボディが大きすぎます") {
                413
            } else {
                400
            };
            HttpResponse::error(status, message)
        }
    };
    write_response(stream, &response)
}

fn write_response(stream: &mut TcpStream, response: &HttpResponse) -> io::Result<()> {
    stream.write_all(&response.to_http_bytes())?;
    stream.flush()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentLengthError {
    Bad,
    TooLarge,
}

fn validate_header_bytes(head: &[u8]) -> Result<(), &'static str> {
    if head.len() > MAX_HEADER_BYTES {
        return Err("HTTP ヘッダが大きすぎます。");
    }
    // Reject bare CR or bare LF (invalid CRLF).
    let mut i = 0usize;
    while i < head.len() {
        match head[i] {
            b'\r' => {
                if head.get(i + 1) != Some(&b'\n') {
                    return Err("HTTP ヘッダの改行が不正です。");
                }
                i += 2;
            }
            b'\n' => {
                return Err("HTTP ヘッダの改行が不正です。");
            }
            _ => i += 1,
        }
    }

    let mut header_count = 0usize;
    // split by CRLF
    let mut start = 0usize;
    let mut line_index = 0usize;
    while start <= head.len() {
        let end = find_subslice(&head[start..], b"\r\n")
            .map(|p| start + p)
            .unwrap_or(head.len());
        let line = &head[start..end];
        if line_index == 0 {
            if line.is_empty() {
                return Err("リクエスト行がありません。");
            }
            if line.len() > MAX_HEADER_LINE_BYTES {
                return Err("リクエスト行が長すぎます。");
            }
        } else if !line.is_empty() {
            header_count += 1;
            if header_count > MAX_HEADER_COUNT {
                return Err("HTTP ヘッダ数が多すぎます。");
            }
            if line.len() > MAX_HEADER_LINE_BYTES {
                return Err("HTTP ヘッダが長すぎます。");
            }
            if !line.contains(&b':') {
                return Err("HTTP ヘッダの形式が不正です。");
            }
            // reject obs-fold (continuation line starting with SP/HT)
            if matches!(line.first(), Some(b' ' | b'\t')) {
                return Err("HTTP ヘッダの形式が不正です。");
            }
        }
        if end == head.len() {
            break;
        }
        start = end + 2;
        line_index += 1;
    }
    Ok(())
}

fn parse_content_length(head: &[u8]) -> Result<usize, ContentLengthError> {
    let mut values: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut line_index = 0usize;
    while start <= head.len() {
        let end = find_subslice(&head[start..], b"\r\n")
            .map(|p| start + p)
            .unwrap_or(head.len());
        let line = &head[start..end];
        if line_index > 0 && !line.is_empty() {
            if let Some(colon) = line.iter().position(|b| *b == b':') {
                let name = &line[..colon];
                let value = &line[colon + 1..];
                if name.eq_ignore_ascii_case(b"content-length") {
                    let value = trim_ascii_ws(value);
                    let value_str =
                        std::str::from_utf8(value).map_err(|_| ContentLengthError::Bad)?;
                    values.push(value_str.to_string());
                }
            }
        }
        if end == head.len() {
            break;
        }
        start = end + 2;
        line_index += 1;
    }
    if values.is_empty() {
        return Ok(0);
    }
    if values.len() > 1 {
        return Err(ContentLengthError::Bad);
    }
    let raw = values[0].trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ContentLengthError::Bad);
    }
    // reject absurdly long numeric strings to avoid overflow surprises
    if raw.len() > 18 {
        return Err(ContentLengthError::TooLarge);
    }
    let parsed = raw.parse::<u64>().map_err(|_| ContentLengthError::Bad)?;
    if parsed > (MAX_BODY_BYTES as u64) {
        return Err(ContentLengthError::TooLarge);
    }
    Ok(parsed as usize)
}

fn trim_ascii_ws(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    &bytes[start..end]
}

fn validate_host_header(request: &HttpRequest) -> Result<(), &'static str> {
    let host = request.header("host").ok_or("Host ヘッダが必要です。")?;
    if !is_local_host_header(host) {
        return Err("Host ヘッダが不正です。");
    }
    Ok(())
}

/// `parse_http_request` を処理する。
pub fn parse_http_request(raw: &[u8]) -> Result<HttpRequest, &'static str> {
    let split = find_subslice(raw, b"\r\n\r\n").ok_or("HTTP ヘッダが読み取れませんでした。")?;
    validate_header_bytes(&raw[..split])?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| "HTTP ヘッダが不正です。")?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or("リクエスト行がありません。")?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or("HTTP メソッドがありません。")?
        .to_ascii_uppercase();
    let target = parts.next().ok_or("リクエスト先がありません。")?;
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or("HTTP ヘッダの形式が不正です。")?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() {
            return Err("HTTP ヘッダ名が不正です。");
        }
        headers.push((name.to_ascii_lowercase(), value.to_string()));
    }
    if headers.len() > MAX_HEADER_COUNT {
        return Err("HTTP ヘッダ数が多すぎます。");
    }
    // Reject duplicate or invalid Content-Length.
    let content_lengths: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name == "content-length")
        .map(|(_, value)| value.as_str())
        .collect();
    if content_lengths.len() > 1 {
        return Err("Content-Length が不正です。");
    }
    let host_count = headers.iter().filter(|(name, _)| name == "host").count();
    if host_count > 1 {
        return Err("Host ヘッダが不正です。");
    }
    if let Some(value) = content_lengths.first() {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Content-Length が不正です。");
        }
        let parsed = value
            .parse::<u64>()
            .map_err(|_| "Content-Length が不正です。")?;
        if parsed > (MAX_BODY_BYTES as u64) {
            return Err("リクエストボディが大きすぎます。");
        }
    }
    let body_bytes = &raw[split + 4..];
    if body_bytes.len() > MAX_BODY_BYTES {
        return Err("リクエストボディが大きすぎます。");
    }
    let body = String::from_utf8(body_bytes.to_vec())
        .map_err(|_| "リクエスト本文が UTF-8 ではありません。")?;
    let request = HttpRequest {
        method,
        path,
        headers,
        body,
    };
    validate_host_header(&request)?;
    Ok(request)
}

/// `handle_request` を処理する。
pub fn handle_request(request: &HttpRequest, state: &SharedState) -> HttpResponse {
    if request.method == "POST" && request.path.starts_with("/api/") && !is_local_request(request) {
        return HttpResponse::error(403, "不正なオリジンからの操作は受け付けません。");
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            let mut state = lock_state(state);
            sync_monitoring(&mut state);
            HttpResponse::html(render_state_html(&state))
        }
        ("GET", "/api/state") => {
            let mut state = lock_state(state);
            HttpResponse::json(200, state_json(&mut state, &[]))
        }
        ("POST", "/api/preset") => handle_preset(request, state),
        ("POST", "/api/estop") => handle_estop(request, state),
        ("POST", "/api/restore") => handle_restore(state),
        ("POST", "/api/check-impact") => handle_check_impact(request, state),
        ("POST", "/api/recovery") => handle_recovery(request, state),
        ("POST", "/api/inspect") => handle_inspect(request, state),
        (_, "/api/state")
        | (_, "/api/preset")
        | (_, "/api/estop")
        | (_, "/api/restore")
        | (_, "/api/check-impact")
        | (_, "/api/recovery")
        | (_, "/api/inspect") => HttpResponse::error(405, "この HTTP メソッドは使えません。"),
        _ => HttpResponse::error(404, "ページが見つかりません。"),
    }
}

fn lock_state(state: &SharedState) -> std::sync::MutexGuard<'_, AppState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn is_local_request(request: &HttpRequest) -> bool {
    let host_ok = request
        .header("host")
        .map(is_local_host_header)
        .unwrap_or(false);
    let origin_ok = request
        .header("origin")
        .map(is_local_origin_header)
        .unwrap_or(false);
    host_ok && origin_ok
}

fn is_local_host_header(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() || value.contains('@') {
        return false;
    }
    let host = if let Some(rest) = value.strip_prefix('[') {
        // IPv6 in brackets: [::1]:port or [::1]
        let Some(end) = rest.find(']') else {
            return false;
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if let Some(port) = after.strip_prefix(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        } else if !after.is_empty() {
            return false;
        }
        host
    } else {
        match value.rsplit_once(':') {
            Some((host, port))
                if !host.is_empty()
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                    && !host.contains(':') =>
            {
                host
            }
            _ => value,
        }
    };
    host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("::1")
}

fn is_local_origin_header(value: &str) -> bool {
    let value = value.trim();
    let rest = match strip_prefix_ignore_case(value, "http://") {
        Some(rest) => rest,
        None => match strip_prefix_ignore_case(value, "https://") {
            Some(rest) => rest,
            None => return false,
        },
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        return false;
    }
    is_local_host_header(rest)
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&value[prefix.len()..])
    } else {
        None
    }
}

fn handle_preset(request: &HttpRequest, state: &SharedState) -> HttpResponse {
    let preset = match parse_preset_body(&request.body) {
        Ok(preset) => preset,
        Err(message) => return HttpResponse::error(400, &message),
    };
    let mut state = lock_state(state);
    state.guard.set_preset(preset);
    HttpResponse::json(200, state_json(&mut state, &[]))
}

fn handle_estop(request: &HttpRequest, state: &SharedState) -> HttpResponse {
    let explicit = match parse_estop_body(&request.body) {
        Ok(value) => value,
        Err(message) => return HttpResponse::error(400, &message),
    };
    let mut state = lock_state(state);
    match explicit {
        Some(true) => state.guard.trigger_estop(),
        Some(false) => state.guard.clear_estop(),
        None => {
            if state.guard.is_estop_active() {
                state.guard.clear_estop();
            } else {
                state.guard.trigger_estop();
            }
        }
    }
    HttpResponse::json(200, state_json(&mut state, &[]))
}

fn handle_restore(state: &SharedState) -> HttpResponse {
    let mut state = lock_state(state);
    refresh_latest_snapshot(&mut state);
    let Some(snapshot_path) = state.latest_snapshot.clone() else {
        return HttpResponse::error(400, "復元できるスナップショットがまだありません。");
    };
    let workspace = state.guard.workspace_root().to_path_buf();
    match snapshot::restore_snapshot(&snapshot_path, &workspace) {
        Ok(restored_files) => {
            let snapshot_label = snapshot_path.display().to_string();
            HttpResponse::json(
                200,
                state_json(
                    &mut state,
                    &[
                        ("restored_files", restored_files.to_string()),
                        ("restored_from", json_string(&snapshot_label)),
                    ],
                ),
            )
        }
        Err(err) => HttpResponse::error(500, &format!("復元に失敗しました: {}", err)),
    }
}

fn handle_check_impact(request: &HttpRequest, state: &SharedState) -> HttpResponse {
    let action = match parse_check_impact_body(&request.body) {
        Ok(action) => action,
        Err(message) => return HttpResponse::error(400, &message),
    };
    let state = lock_state(state);
    let decision = state.guard.evaluate(&action);
    HttpResponse::json(200, decision_json(&decision))
}

fn handle_recovery(request: &HttpRequest, state: &SharedState) -> HttpResponse {
    let choice = match parse_recovery_choice(&request.body) {
        Ok(choice) => choice,
        Err(message) => return HttpResponse::error(400, &message),
    };
    let mut state = lock_state(state);
    sync_monitoring(&mut state);
    if state.recovery.state() != RecoveryState::AutoPaused {
        return HttpResponse::error(
            409,
            "いまは自動一時停止中ではないため、選んだ方法で再開できません。",
        );
    }
    match state.recovery.apply(choice) {
        Ok(_) => {
            state.watchdog.heartbeat_now();
            let label = choice.label();
            let fields = [
                (
                    "recovery_choice",
                    json_string(recovery_choice_token(choice)),
                ),
                ("recovery_label", json_string(label)),
                (
                    "message",
                    json_string(&format!("「{}」を選びました。", label)),
                ),
            ];
            HttpResponse::json(200, state_json(&mut state, &fields))
        }
        Err(err) => HttpResponse::error(409, &err.to_string()),
    }
}

struct InspectOptions {
    instruction: Option<String>,
    executor_id: Option<String>,
}

fn handle_inspect(request: &HttpRequest, state: &SharedState) -> HttpResponse {
    let options = match parse_inspect_options(&request.body) {
        Ok(options) => options,
        Err(message) => return HttpResponse::error(400, &message),
    };
    let mut state = lock_state(state);
    refresh_latest_snapshot(&mut state);
    let Some(snapshot_path) = state.latest_snapshot.clone() else {
        return HttpResponse::error(400, "確認できるスナップショットがまだありません。");
    };
    let workspace = state.guard.workspace_root().to_path_buf();
    let diff = match snapshot::diff_workspace_against_snapshot(&snapshot_path, &workspace) {
        Ok(diff) => diff,
        Err(err) => {
            return HttpResponse::error(500, &format!("変更内容を確認できませんでした: {}", err));
        }
    };
    let changed_count = diff.added.len() + diff.modified.len() + diff.deleted.len();
    let report = if changed_count == 0 {
        InspectionReport {
            verdict: InspectionVerdict::Approved,
            not_broken: true,
            matches_instruction: true,
            no_secrets: true,
            reasons: Vec::new(),
        }
    } else {
        let mut changes = Vec::new();
        for relative in &diff.added {
            changes.push(FileChange::new(
                relative.to_string_lossy().into_owned(),
                String::new(),
                read_text_lossy(&workspace.join(relative)),
            ));
        }
        for relative in &diff.modified {
            changes.push(FileChange::new(
                relative.to_string_lossy().into_owned(),
                read_text_lossy(&snapshot_path.join(relative)),
                read_text_lossy(&workspace.join(relative)),
            ));
        }
        for relative in &diff.deleted {
            changes.push(FileChange::new(
                relative.to_string_lossy().into_owned(),
                read_text_lossy(&snapshot_path.join(relative)),
                String::new(),
            ));
        }
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        let default_instruction = format!(
            "{} を更新",
            changes
                .iter()
                .map(|change| change.path.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        );
        let instruction = options
            .instruction
            .filter(|instruction| !instruction.trim().is_empty())
            .unwrap_or(default_instruction);
        let executor_id = options
            .executor_id
            .unwrap_or_else(|| DEFAULT_EXECUTOR_ID.to_string());
        let artifact = ExecutionArtifact::new(instruction, executor_id, changes);
        let inspector = LocalHeuristicInspector::new(INSPECTOR_ID);
        inspector.inspect(&artifact)
    };
    let summary = report.format_plain_summary();
    state.last_inspector_summary = Some(summary.clone());
    state.last_inspector_verdict = Some(report.verdict);
    let summary_lines = summary
        .lines()
        .map(json_string)
        .collect::<Vec<_>>()
        .join(",");
    let fields = [
        ("summary", json_string(&summary)),
        ("summary_lines", format!("[{}]", summary_lines)),
        ("verdict", json_string(verdict_token(report.verdict))),
        ("not_broken", report.not_broken.to_string()),
        (
            "matches_instruction",
            report.matches_instruction.to_string(),
        ),
        ("no_secrets", report.no_secrets.to_string()),
        ("changed_file_count", changed_count.to_string()),
    ];
    HttpResponse::json(200, state_json(&mut state, &fields))
}

fn read_text_lossy(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}

fn parse_recovery_choice(body: &str) -> Result<RecoveryChoice, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("やり直し方法を指定してください。".to_string());
    }
    let token = if trimmed.starts_with('{') {
        let value = parse_json(trimmed)?;
        json_str(&value, &["choice", "recovery", "action", "kind"])
            .ok_or_else(|| "choice を指定してください。".to_string())?
    } else {
        trimmed.trim_matches('"').to_string()
    };
    let normalized: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    match normalized.as_str() {
        "retry" => Ok(RecoveryChoice::Retry),
        "changeinstruction" => Ok(RecoveryChoice::ChangeInstruction),
        "restoreandexit" => Ok(RecoveryChoice::RestoreAndExit),
        _ => Err(
            "使えない選択です。やり直す・指示を変える・元に戻して終了 のいずれかを指定してください。"
                .to_string(),
        ),
    }
}

fn parse_inspect_options(body: &str) -> Result<InspectOptions, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(InspectOptions {
            instruction: None,
            executor_id: None,
        });
    }
    let value = parse_json(trimmed)?;
    if value.as_object().is_none() {
        return Err("確認の指定は JSON オブジェクトにしてください。".to_string());
    }
    Ok(InspectOptions {
        instruction: json_str(&value, &["instruction", "user_instruction"]),
        executor_id: json_str(&value, &["executor_id", "executor"]),
    })
}

fn sync_monitoring(state: &mut AppState) {
    let watchdog = state.watchdog.check_now();
    if watchdog == WatchdogState::AutoPaused
        && state.recovery.state() != RecoveryState::AutoPaused
        && !state.recovery.state().is_terminal()
    {
        state.recovery.mark_auto_paused();
    }
}

fn watchdog_state_token(state: WatchdogState) -> &'static str {
    match state {
        WatchdogState::Active => "active",
        WatchdogState::AutoPaused => "auto_paused",
    }
}

fn recovery_state_token(state: RecoveryState) -> &'static str {
    match state {
        RecoveryState::Active => "active",
        RecoveryState::AutoPaused => "auto_paused",
        RecoveryState::Resumed => "resumed",
        RecoveryState::AwaitingInstruction => "awaiting_instruction",
        RecoveryState::RestoredAndExited => "restored_and_exited",
    }
}

fn recovery_choice_token(choice: RecoveryChoice) -> &'static str {
    match choice {
        RecoveryChoice::Retry => "retry",
        RecoveryChoice::ChangeInstruction => "change_instruction",
        RecoveryChoice::RestoreAndExit => "restore_and_exit",
    }
}

fn verdict_token(verdict: InspectionVerdict) -> &'static str {
    match verdict {
        InspectionVerdict::Approved => "approved",
        InspectionVerdict::Rejected => "rejected",
    }
}

fn find_latest_snapshot(workspace: &Path) -> Option<PathBuf> {
    let root = workspace.join(".hako-snapshots");
    let entries = fs::read_dir(root).ok()?;
    let mut best: Option<(u128, String, PathBuf)> = None;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(timestamp) = name
            .strip_prefix("snap-")
            .and_then(|rest| rest.parse::<u128>().ok())
        else {
            continue;
        };
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let candidate = entry.path();
        let replace = match &best {
            None => true,
            Some((best_ts, best_name, _)) => {
                timestamp > *best_ts || (timestamp == *best_ts && name > best_name.as_str())
            }
        };
        if replace {
            best = Some((timestamp, name.to_string(), candidate));
        }
    }
    best.map(|(_, _, path)| path)
}

fn refresh_latest_snapshot(state: &mut AppState) {
    let workspace = state.guard.workspace_root().to_path_buf();
    let discovered = find_latest_snapshot(&workspace);
    let existing = state.latest_snapshot.as_ref().filter(|path| path.is_dir());
    match existing {
        None => state.latest_snapshot = discovered,
        Some(existing) => {
            if let Some(newest) = discovered {
                let snapshot_root = workspace.join(".hako-snapshots");
                if newest.as_path() != existing.as_path() && existing.starts_with(&snapshot_root) {
                    state.latest_snapshot = Some(newest);
                }
            }
        }
    }
}

fn preset_token(preset: SafetyPreset) -> &'static str {
    match preset {
        SafetyPreset::ReadOnly => "read_only",
        SafetyPreset::WorkspaceOnly => "workspace_only",
        SafetyPreset::ExternalWithConfirm => "external_with_confirm",
    }
}

fn preset_display_label(preset: SafetyPreset) -> &'static str {
    match preset {
        SafetyPreset::ReadOnly => "読むだけ",
        SafetyPreset::WorkspaceOnly => "フォルダ内だけ",
        SafetyPreset::ExternalWithConfirm => "確認付き外部送信",
    }
}

fn parse_preset_token(token: &str) -> Option<SafetyPreset> {
    let normalized: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    match normalized.as_str() {
        "readonly" => Some(SafetyPreset::ReadOnly),
        "workspaceonly" => Some(SafetyPreset::WorkspaceOnly),
        "externalwithconfirm" => Some(SafetyPreset::ExternalWithConfirm),
        _ => None,
    }
}

fn parse_preset_body(body: &str) -> Result<SafetyPreset, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("プリセットを指定してください。".to_string());
    }
    let token = if trimmed.starts_with('{') {
        let value = parse_json(trimmed)?;
        json_str(&value, &["preset"]).ok_or_else(|| "preset を指定してください。".to_string())?
    } else {
        trimmed.trim_matches('"').to_string()
    };
    parse_preset_token(&token).ok_or_else(|| "使えないプリセットです。".to_string())
}

fn parse_estop_body(body: &str) -> Result<Option<bool>, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value = parse_json(trimmed)?;
    for key in ["active", "estop", "estop_active"] {
        if let Some(field) = json_get(&value, key) {
            return field
                .as_bool()
                .map(Some)
                .ok_or_else(|| format!("{} は true か false で指定してください。", key));
        }
    }
    Ok(None)
}

fn parse_check_impact_body(body: &str) -> Result<ActionKind, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("操作内容を指定してください。".to_string());
    }
    let value = parse_json(trimmed)?;
    if value.as_object().is_none() {
        return Err("操作内容は JSON オブジェクトで指定してください。".to_string());
    }
    let action_node = json_get(&value, "action")
        .or_else(|| json_get(&value, "kind"))
        .or_else(|| json_get(&value, "type"))
        .or_else(|| json_get(&value, "operation"))
        .or_else(|| json_get(&value, "op"));

    let (kind_token, source) = match action_node {
        Some(JsonValue::String(token)) => (token.clone(), &value),
        Some(node @ JsonValue::Object(_)) => {
            let token = json_str(node, &["kind", "type", "action", "operation", "op"])
                .ok_or_else(|| "操作の種類を指定してください。".to_string())?;
            (token, node)
        }
        Some(_) => {
            return Err("操作の種類は文字列で指定してください。".to_string());
        }
        None => {
            let mut found = None;
            for variant in ["ReadFile", "WriteFile", "DeletePath", "ExternalSend"] {
                if let Some(inner) = json_get(&value, variant) {
                    found = Some((variant.to_string(), inner));
                    break;
                }
            }
            match found {
                Some((token, inner)) if inner.as_object().is_some() => (token, inner),
                Some((token, _)) => (token, &value),
                None => return Err("操作の種類（action）を指定してください。".to_string()),
            }
        }
    };

    let normalized: String = kind_token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    match normalized.as_str() {
        "read" | "readfile" => Ok(ActionKind::ReadFile {
            path: action_path(source),
        }),
        "write" | "writefile" => Ok(ActionKind::WriteFile {
            path: action_path(source),
            content: json_str(source, &["content", "text", "body"]).unwrap_or_default(),
        }),
        "delete" | "deletepath" | "remove" | "removefile" | "removepath" => {
            Ok(ActionKind::DeletePath {
                path: action_path(source),
            })
        }
        "externalsend" | "external" | "send" => Ok(ActionKind::ExternalSend {
            destination: json_str(source, &["destination", "target", "url", "host"])
                .unwrap_or_default(),
            payload: json_str(source, &["payload", "content", "text", "body", "data"])
                .unwrap_or_default(),
        }),
        _ => Err(format!("使えない操作の種類です: {}", kind_token)),
    }
}

fn action_path(source: &JsonValue) -> PathBuf {
    PathBuf::from(json_str(source, &["path", "file", "target_path"]).unwrap_or_default())
}

fn decision_json(decision: &GuardDecision) -> String {
    match decision {
        GuardDecision::Allow => format!(
            r#"{{"ok":true,"decision":"allow","allowed":true,"message":{}}}"#,
            json_string("この操作は許可されています。")
        ),
        GuardDecision::Deny { reason } => format!(
            r#"{{"ok":true,"decision":"deny","allowed":false,"reason":{},"message":{}}}"#,
            json_string(reason),
            json_string(reason)
        ),
        GuardDecision::NeedsConfirmation { impact } => {
            let message = json_string(&impact.plain_message);
            format!(
                r#"{{"ok":true,"decision":"needs_confirmation","allowed":false,"needs_confirmation":true,"impact":{{"files_affected":{},"sends_data_outside":{},"reversible":{},"plain_message":{}}},"plain_message":{},"message":{}}}"#,
                impact.files_affected,
                impact.sends_data_outside,
                impact.reversible,
                message,
                message,
                message
            )
        }
    }
}

fn state_json(state: &mut AppState, extra: &[(&str, String)]) -> String {
    sync_monitoring(state);
    refresh_latest_snapshot(state);
    let mut fields: Vec<(&str, String)> = Vec::new();
    fields.push(("ok", "true".to_string()));
    fields.extend(extra.iter().map(|(key, value)| (*key, value.clone())));
    fields.push(("estop", state.guard.is_estop_active().to_string()));
    fields.push(("preset", json_string(preset_token(state.guard.preset()))));
    fields.push(("remaining_runs", state.budget.remaining_runs().to_string()));
    fields.push(("remaining_yen", state.budget.remaining_yen().to_string()));
    fields.push((
        "daily_run_limit",
        state.budget.daily_run_limit().to_string(),
    ));
    fields.push((
        "daily_yen_limit",
        state.budget.daily_yen_limit().to_string(),
    ));
    fields.push(("budget_date", json_string(state.budget.date_key())));
    fields.push((
        "watchdog_state",
        json_string(watchdog_state_token(state.watchdog.state())),
    ));
    fields.push((
        "watchdog",
        format!(
            r#"{{"state":{},"auto_paused":{},"timeout_secs":{},"last_heartbeat_secs":{}}}"#,
            json_string(watchdog_state_token(state.watchdog.state())),
            state.watchdog.is_auto_paused(),
            state.watchdog.timeout_secs(),
            state.watchdog.last_heartbeat_secs()
        ),
    ));
    fields.push((
        "recovery_state",
        json_string(recovery_state_token(state.recovery.state())),
    ));
    fields.push((
        "inspector_summary",
        match &state.last_inspector_summary {
            Some(summary) => json_string(summary),
            None => "null".to_string(),
        },
    ));
    fields.push((
        "inspector_verdict",
        match state.last_inspector_verdict {
            Some(verdict) => json_string(verdict_token(verdict)),
            None => "null".to_string(),
        },
    ));
    fields.push((
        "latest_snapshot",
        match &state.latest_snapshot {
            Some(path) => json_string(&path.display().to_string()),
            None => "null".to_string(),
        },
    ));
    fields.push((
        "workspace",
        json_string(&state.guard.workspace_root().display().to_string()),
    ));
    fields.push((
        "board",
        format!(
            r#"{{"working":{},"reviewing":{},"waiting_user":{}}}"#,
            json_string(&state.board.working),
            json_string(&state.board.reviewing),
            json_string(&state.board.waiting_user)
        ),
    ));
    let mut out = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", json_string(key), value);
    }
    out.push('}');
    out
}

fn error_json(message: &str) -> String {
    format!(r#"{{"ok":false,"error":{}}}"#, json_string(message))
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

fn json_get<'a>(value: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    value
        .as_object()?
        .iter()
        .find(|(entry_key, _)| entry_key.eq_ignore_ascii_case(key))
        .map(|(_, entry_value)| entry_value)
}

fn json_str(value: &JsonValue, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        json_get(value, key)
            .and_then(JsonValue::as_str)
            .map(str::to_string)
    })
}

fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err("JSON の末尾に余分なデータがあります。".to_string());
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl JsonParser<'_> {
    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_whitespace();
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "JSON が途中で終わっています。".to_string())?;
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal("true", JsonValue::Bool(true)),
            b'f' => self.parse_literal("false", JsonValue::Bool(false)),
            b'n' => self.parse_literal("null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("JSON の値が不正です。".to_string()),
        }
    }

    fn enter_container(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > 32 {
            return Err("JSON の入れ子が深すぎます。".to_string());
        }
        Ok(())
    }

    fn leave_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.enter_container()?;
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.leave_container();
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err("JSON オブジェクトのキーが不正です。".to_string());
            }
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("JSON オブジェクトの区切りが不正です。".to_string());
            }
            self.pos += 1;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err("JSON オブジェクトの終わりが不正です。".to_string()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.enter_container()?;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.leave_container();
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_whitespace();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("JSON 配列の終わりが不正です。".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "JSON 文字列が途中で終わっています。".to_string())?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "JSON エスケープが途中で終わっています。".to_string())?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos) != Some(&b'\\')
                                    || self.bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return Err("JSON のサロゲートが不正です。".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("JSON のサロゲートが不正です。".to_string());
                                }
                                let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                char::from_u32(combined)
                                    .ok_or_else(|| "JSON の文字が不正です。".to_string())?
                            } else {
                                char::from_u32(code)
                                    .ok_or_else(|| "JSON の文字が不正です。".to_string())?
                            };
                            out.push(ch);
                        }
                        _ => return Err("JSON のエスケープが不正です。".to_string()),
                    }
                }
                b if b < 0x20 => {
                    return Err("JSON 文字列に制御文字が含まれています。".to_string());
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "JSON 文字列が UTF-8 ではありません。".to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "JSON 文字列が不正です。".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "JSON の Unicode エスケープが途中で終わっています。".to_string())?;
        let text = std::str::from_utf8(slice)
            .map_err(|_| "JSON の Unicode エスケープが不正です。".to_string())?;
        let code = u32::from_str_radix(text, 16)
            .map_err(|_| "JSON の Unicode エスケープが不正です。".to_string())?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(byte) = self.bytes.get(self.pos) {
            if byte.is_ascii_digit() || matches!(byte, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "JSON の数値が不正です。".to_string())?;
        let number = text
            .parse::<f64>()
            .map_err(|_| "JSON の数値が不正です。".to_string())?;
        Ok(JsonValue::Number(number))
    }

    fn parse_literal(&mut self, literal: &str, value: JsonValue) -> Result<JsonValue, String> {
        let bytes = literal.as_bytes();
        if self.bytes.get(self.pos..self.pos + bytes.len()) == Some(bytes) {
            self.pos += bytes.len();
            Ok(value)
        } else {
            Err("JSON の値が不正です。".to_string())
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some(byte) = self.bytes.get(self.pos) {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct UiTestLayout {
        base: PathBuf,
    }

    impl UiTestLayout {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "hako-guard-ui-test-{}-{}",
                std::process::id(),
                id
            ));
            fs::create_dir_all(&base).expect("create temp base");
            Self { base }
        }

        fn workspace(&self) -> PathBuf {
            let ws = self.base.join("ws");
            fs::create_dir_all(&ws).expect("create temp workspace");
            ws
        }
    }

    impl Drop for UiTestLayout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn local_request(method: &str, path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers: vec![
                ("host".to_string(), "127.0.0.1:18420".to_string()),
                ("origin".to_string(), "http://127.0.0.1:18420".to_string()),
                ("content-type".to_string(), "application/json".to_string()),
            ],
            body: body.to_string(),
        }
    }

    fn body_text(response: &HttpResponse) -> &str {
        response.body.as_str()
    }

    #[test]
    fn renders_escaped_local_dashboard() {
        let guard = PolicyGuard::new("/tmp/<box>", SafetyPreset::WorkspaceOnly);
        let budget = BudgetGuard::new(10, 300);
        let html = render_dashboard_html(&guard, &budget);
        assert!(html.contains("&lt;box&gt;"));
        assert!(html.contains("緊急停止"));
        assert!(html.contains("作業前へ完全復元"));
    }

    #[test]
    fn dashboard_script_uses_api_without_inner_html() {
        let guard = PolicyGuard::new("/tmp/safe-box", SafetyPreset::WorkspaceOnly);
        let budget = BudgetGuard::new(10, 300);
        let html = render_dashboard_html(&guard, &budget);
        assert!(html.contains("<script>"));
        assert!(html.contains("/api/state"));
        assert!(html.contains("/api/estop"));
        assert!(html.contains("/api/restore"));
        assert!(html.contains("/api/preset"));
        assert!(html.contains("textContent"));
        assert!(!html.contains("innerHTML"));
        assert!(!html.contains("eval("));
        assert!(html.contains("data-preset=\"read_only\""));
        assert!(html.contains("data-preset=\"workspace_only\""));
        assert!(html.contains("data-preset=\"external_with_confirm\""));
    }

    #[test]
    fn serves_dashboard_with_strict_csp_headers() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let response = handle_request(&local_request("GET", "/", ""), &state);
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "text/html; charset=utf-8");
        let csp = response
            .headers
            .iter()
            .find(|(name, _)| *name == "Content-Security-Policy")
            .map(|(_, value)| *value)
            .expect("csp header");
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("script-src"));
        assert!(!response.body.contains("http://cdn"));
    }

    #[test]
    fn get_state_returns_initial_state_json() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        let state = new_shared_state(&ws);
        let response = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert_eq!(response.status, 200);
        let body = body_text(&response);
        assert!(body.contains("\"ok\":true"));
        assert!(body.contains("\"estop\":false"));
        assert!(body.contains("\"preset\":\"workspace_only\""));
        assert!(body.contains("\"remaining_runs\":20"));
        assert!(body.contains("\"remaining_yen\":500"));
        assert!(body.contains("\"latest_snapshot\":null"));
        assert!(body.contains("\"board\":"));
    }

    #[test]
    fn post_preset_switches_all_safety_presets() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());

        for (token, expected) in [
            ("read_only", SafetyPreset::ReadOnly),
            ("workspace_only", SafetyPreset::WorkspaceOnly),
            ("external_with_confirm", SafetyPreset::ExternalWithConfirm),
        ] {
            let response = handle_request(
                &local_request(
                    "POST",
                    "/api/preset",
                    &format!(r#"{{"preset":"{}"}}"#, token),
                ),
                &state,
            );
            assert_eq!(response.status, 200, "preset={token}");
            assert!(response.body.contains(&format!("\"preset\":\"{token}\"")));
            assert_eq!(state.lock().unwrap().guard.preset(), expected);
        }

        let invalid = handle_request(
            &local_request("POST", "/api/preset", r#"{"preset":"anything"}"#),
            &state,
        );
        assert_eq!(invalid.status, 400);
        assert!(invalid.body.contains("\"ok\":false"));
        assert_eq!(
            state.lock().unwrap().guard.preset(),
            SafetyPreset::ExternalWithConfirm
        );
    }

    #[test]
    fn post_estop_toggles_and_accepts_explicit_value() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());

        let first = handle_request(&local_request("POST", "/api/estop", ""), &state);
        assert_eq!(first.status, 200);
        assert!(first.body.contains("\"estop\":true"));
        assert!(state.lock().unwrap().guard.is_estop_active());

        let second = handle_request(&local_request("POST", "/api/estop", "{}"), &state);
        assert_eq!(second.status, 200);
        assert!(second.body.contains("\"estop\":false"));
        assert!(!state.lock().unwrap().guard.is_estop_active());

        let third = handle_request(
            &local_request("POST", "/api/estop", r#"{"active":true}"#),
            &state,
        );
        assert!(third.body.contains("\"estop\":true"));
        let fourth = handle_request(
            &local_request("POST", "/api/estop", r#"{"active":false}"#),
            &state,
        );
        assert!(fourth.body.contains("\"estop\":false"));

        let invalid = handle_request(
            &local_request("POST", "/api/estop", r#"{"active":"yes"}"#),
            &state,
        );
        assert_eq!(invalid.status, 400);
    }

    #[test]
    fn post_restore_returns_safe_error_without_snapshot() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let response = handle_request(&local_request("POST", "/api/restore", ""), &state);
        assert_eq!(response.status, 400);
        assert!(response.body.contains("\"ok\":false"));
        assert!(response.body.contains("\"error\":"));
    }

    #[test]
    fn post_restore_restores_latest_snapshot() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        fs::write(ws.join("note.txt"), "before").unwrap();
        let rec = snapshot::create_snapshot(&ws, &ws.join(".hako-snapshots")).unwrap();
        fs::write(ws.join("note.txt"), "after").unwrap();
        fs::write(ws.join("extra.txt"), "extra").unwrap();

        let state = new_shared_state(&ws);
        assert_eq!(
            state.lock().unwrap().latest_snapshot.as_ref(),
            Some(&rec.path)
        );

        let response = handle_request(&local_request("POST", "/api/restore", ""), &state);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"ok\":true"));
        assert!(response.body.contains("\"restored_files\":1"));
        assert_eq!(fs::read_to_string(ws.join("note.txt")).unwrap(), "before");
        assert!(!ws.join("extra.txt").exists());
        assert!(response.body.contains(&rec.id));
    }

    #[test]
    fn check_impact_allows_safe_write_and_read_inside_workspace() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());

        let write = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"write_file","path":"drafts/note.txt","content":"hello"}"#,
            ),
            &state,
        );
        assert_eq!(write.status, 200);
        assert!(write.body.contains("\"decision\":\"allow\""));
        assert!(write.body.contains("\"allowed\":true"));

        let read = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"ReadFile","path":"drafts/note.txt"}"#,
            ),
            &state,
        );
        assert_eq!(read.status, 200);
        assert!(read.body.contains("\"decision\":\"allow\""));
    }

    #[test]
    fn check_impact_denies_outside_path_secret_and_delete() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());

        let outside = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"write_file","path":"../escape.txt","content":"hello"}"#,
            ),
            &state,
        );
        assert_eq!(outside.status, 200);
        assert!(outside.body.contains("\"decision\":\"deny\""));
        assert!(outside.body.contains("\"allowed\":false"));
        assert!(outside.body.contains("\"reason\":"));

        let secret = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"write_file","path":"note.txt","content":"token ghp_1234567890abcdef"}"#,
            ),
            &state,
        );
        assert!(secret.body.contains("\"decision\":\"deny\""));
        assert!(secret.body.contains("秘密情報"));

        let delete = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"delete_path","path":"note.txt"}"#,
            ),
            &state,
        );
        assert!(delete.body.contains("\"decision\":\"deny\""));
    }

    #[test]
    fn check_impact_returns_needs_confirmation_for_external_send() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        state
            .lock()
            .unwrap()
            .guard
            .set_preset(SafetyPreset::ExternalWithConfirm);

        let response = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"external_send","destination":"example.invalid","payload":"hello"}"#,
            ),
            &state,
        );
        assert_eq!(response.status, 200);
        assert!(response
            .body
            .contains("\"decision\":\"needs_confirmation\""));
        assert!(response.body.contains("\"sends_data_outside\":true"));
        assert!(response.body.contains("\"reversible\":false"));
        assert!(response.body.contains("\"plain_message\":"));
        assert!(response.body.contains("example.invalid"));
    }

    #[test]
    fn check_impact_respects_estop_and_rejects_bad_requests() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        state.lock().unwrap().guard.trigger_estop();
        let stopped = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"read","path":"note.txt"}"#,
            ),
            &state,
        );
        assert!(stopped.body.contains("\"decision\":\"deny\""));

        let bad_json = handle_request(&local_request("POST", "/api/check-impact", "{"), &state);
        assert_eq!(bad_json.status, 400);
        assert!(bad_json.body.contains("\"ok\":false"));

        let unknown = handle_request(
            &local_request(
                "POST",
                "/api/check-impact",
                r#"{"action":"launch_missile","path":"x"}"#,
            ),
            &state,
        );
        assert_eq!(unknown.status, 400);
    }

    #[test]
    fn rejects_post_requests_with_foreign_origin_or_host() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let paths = [
            ("/api/preset", r#"{"preset":"read_only"}"#),
            ("/api/estop", ""),
            ("/api/restore", ""),
            (
                "/api/check-impact",
                r#"{"action":"read","path":"note.txt"}"#,
            ),
            ("/api/recovery", r#"{"choice":"retry"}"#),
            ("/api/inspect", ""),
        ];
        for (path, body) in paths {
            let mut foreign_origin = local_request("POST", path, body);
            for (name, value) in &mut foreign_origin.headers {
                if name == "origin" {
                    *value = "http://evil.example".to_string();
                }
            }
            let response = handle_request(&foreign_origin, &state);
            assert_eq!(response.status, 403, "origin path={path}");
            assert!(response.body.contains("\"ok\":false"));

            let mut foreign_host = local_request("POST", path, body);
            for (name, value) in &mut foreign_host.headers {
                if name == "host" {
                    *value = "evil.example:18420".to_string();
                }
            }
            let response = handle_request(&foreign_host, &state);
            assert_eq!(response.status, 403, "host path={path}");

            let mut missing_origin = local_request("POST", path, body);
            missing_origin.headers.retain(|(name, _)| name != "origin");
            assert_eq!(handle_request(&missing_origin, &state).status, 403);

            let mut missing_host = local_request("POST", path, body);
            missing_host.headers.retain(|(name, _)| name != "host");
            assert_eq!(handle_request(&missing_host, &state).status, 403);
        }
    }

    #[test]
    fn allows_localhost_and_loopback_origins() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        for (host, origin) in [
            ("localhost:18420", "http://localhost:18420"),
            ("127.0.0.1:18420", "http://127.0.0.1"),
            ("LOCALHOST", "https://localhost:18420"),
        ] {
            let mut request = local_request("POST", "/api/estop", "");
            for (name, value) in &mut request.headers {
                if name == "host" {
                    *value = host.to_string();
                }
                if name == "origin" {
                    *value = origin.to_string();
                }
            }
            assert_eq!(handle_request(&request, &state).status, 200, "{origin}");
        }
    }

    #[test]
    fn rejects_bad_origins_and_handles_unknown_routes() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        for origin in [
            "null",
            "http://127.0.0.1.evil.example",
            "http://user:pass@localhost", // betterleaks:allow
            "file://127.0.0.1",
            "http://localhost/path",
            "http://evil.example",
        ] {
            let mut request = local_request("POST", "/api/estop", "");
            for (name, value) in &mut request.headers {
                if name == "origin" {
                    *value = origin.to_string();
                }
            }
            assert_eq!(handle_request(&request, &state).status, 403, "{origin}");
        }
        assert_eq!(
            handle_request(&local_request("GET", "/api/unknown", ""), &state).status,
            404
        );
        assert_eq!(
            handle_request(&local_request("GET", "/api/preset", ""), &state).status,
            405
        );
    }

    #[test]
    fn parses_http_request_with_headers_and_body() {
        let raw = b"POST /api/preset?ignored=1 HTTP/1.1\r\nHost: 127.0.0.1:18420\r\nOrigin: http://127.0.0.1:18420\r\nContent-Length: 24\r\n\r\n{\"preset\":\"read_only\"}";
        let request = parse_http_request(raw).unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/api/preset");
        assert_eq!(request.header("host"), Some("127.0.0.1:18420"));
        assert_eq!(request.header("origin"), Some("http://127.0.0.1:18420"));
        assert_eq!(request.body, r#"{"preset":"read_only"}"#);
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").is_ok());
        assert!(parse_http_request(b"broken").is_err());
    }

    #[test]
    fn state_includes_budget_limits_watchdog_and_inspector_fields() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let response = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"daily_run_limit\":20"));
        assert!(response.body.contains("\"daily_yen_limit\":500"));
        assert!(response.body.contains("\"watchdog_state\":\"active\""));
        assert!(response.body.contains("\"recovery_state\":\"active\""));
        assert!(response.body.contains("\"inspector_summary\":null"));
        assert!(response.body.contains("\"inspector_verdict\":null"));

        {
            let mut st = state.lock().unwrap();
            st.budget = BudgetGuard::with_date("2030-01-01", 3, 300);
            st.budget.record_success(50);
        }
        let response = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert!(response.body.contains("\"remaining_runs\":2"));
        assert!(response.body.contains("\"remaining_yen\":250"));
        assert!(response.body.contains("\"daily_run_limit\":3"));
        assert!(response.body.contains("\"daily_yen_limit\":300"));
    }

    #[test]
    fn state_loads_persisted_budget_file() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        let mut budget = BudgetGuard::new(5, 500);
        budget.record_success(20);
        budget.save(&ws.join(BUDGET_STATE_FILE_NAME)).unwrap();
        let state = new_shared_state(&ws);
        let response = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"remaining_runs\":4"));
        assert!(response.body.contains("\"remaining_yen\":480"));
        assert!(response.body.contains("\"daily_run_limit\":5"));
        assert!(response.body.contains("\"daily_yen_limit\":500"));
        assert!(response.body.contains("\"budget_date\":"));
    }

    #[test]
    fn state_marks_watchdog_and_recovery_auto_paused_on_timeout() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        state.lock().unwrap().watchdog = TaskWatchdog::with_last_heartbeat(0, 60);
        let response = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"watchdog_state\":\"auto_paused\""));
        assert!(response.body.contains("\"recovery_state\":\"auto_paused\""));
        assert!(response.body.contains("\"auto_paused\":true"));
    }

    #[test]
    fn post_recovery_applies_three_choices_after_auto_pause() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());

        let not_paused = handle_request(
            &local_request("POST", "/api/recovery", r#"{"choice":"retry"}"#),
            &state,
        );
        assert_eq!(not_paused.status, 409);
        assert!(not_paused.body.contains("\"ok\":false"));

        for (choice, expected) in [
            ("retry", "resumed"),
            ("change_instruction", "awaiting_instruction"),
            ("restore_and_exit", "restored_and_exited"),
        ] {
            state.lock().unwrap().watchdog = TaskWatchdog::with_last_heartbeat(0, 60);
            let response = handle_request(
                &local_request(
                    "POST",
                    "/api/recovery",
                    &format!(r#"{{"choice":"{}"}}"#, choice),
                ),
                &state,
            );
            assert_eq!(response.status, 200, "choice={choice}");
            assert!(
                response
                    .body
                    .contains(&format!("\"recovery_state\":\"{}\"", expected)),
                "body={}",
                response.body
            );
            assert!(response.body.contains("\"watchdog_state\":\"active\""));
            assert!(response.body.contains("\"ok\":true"));
        }

        let invalid = handle_request(
            &local_request("POST", "/api/recovery", r#"{"choice":"explode"}"#),
            &state,
        );
        assert_eq!(invalid.status, 400);
        let bad_json = handle_request(&local_request("POST", "/api/recovery", "{"), &state);
        assert_eq!(bad_json.status, 400);
    }

    #[test]
    fn post_inspect_returns_plain_summary_for_snapshot_diff() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        fs::write(ws.join("note.txt"), "old note").unwrap();
        let rec = snapshot::create_snapshot(&ws, &ws.join(".hako-snapshots")).unwrap();
        fs::write(ws.join("note.txt"), "new note content").unwrap();
        fs::write(ws.join("added.txt"), "added content").unwrap();
        let state = new_shared_state(&ws);
        assert_eq!(
            state.lock().unwrap().latest_snapshot.as_ref(),
            Some(&rec.path)
        );

        let response = handle_request(&local_request("POST", "/api/inspect", ""), &state);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"ok\":true"));
        assert!(response.body.contains("\"verdict\":\"approved\""));
        assert!(response.body.contains("\"inspector_verdict\":\"approved\""));
        assert!(response.body.contains("\"not_broken\":true"));
        assert!(response.body.contains("\"matches_instruction\":true"));
        assert!(response.body.contains("\"no_secrets\":true"));
        assert!(response.body.contains("\"changed_file_count\":2"));
        assert!(response.body.contains("壊していない"));
        assert!(response.body.contains("指示通り"));
        assert!(response.body.contains("秘密なし"));
        assert!(response.body.contains("\\n"));
        let summary = state
            .lock()
            .unwrap()
            .last_inspector_summary
            .clone()
            .unwrap();
        assert!(summary.lines().count() <= 3);
        assert_eq!(
            state.lock().unwrap().last_inspector_verdict,
            Some(InspectionVerdict::Approved)
        );

        let state_response = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert!(state_response
            .body
            .contains("\"inspector_verdict\":\"approved\""));
        assert!(state_response.body.contains("壊していない"));
    }

    #[test]
    fn post_inspect_detects_secret_mismatch_and_self_approval() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        fs::write(ws.join("note.txt"), "clean").unwrap();
        snapshot::create_snapshot(&ws, &ws.join(".hako-snapshots")).unwrap();
        let state = new_shared_state(&ws);

        fs::write(ws.join("note.txt"), "token ghp_1234567890abcdef").unwrap();
        let secret = handle_request(&local_request("POST", "/api/inspect", ""), &state);
        assert_eq!(secret.status, 200);
        assert!(secret.body.contains("\"verdict\":\"rejected\""));
        assert!(secret.body.contains("\"no_secrets\":false"));
        assert!(secret.body.contains("秘密なし=NG"));

        fs::write(ws.join("note.txt"), "totally clean content").unwrap();
        let mismatch = handle_request(
            &local_request(
                "POST",
                "/api/inspect",
                r#"{"instruction":"completely unrelated zebra topic"}"#,
            ),
            &state,
        );
        assert!(mismatch.body.contains("\"matches_instruction\":false"));
        assert!(mismatch.body.contains("\"verdict\":\"rejected\""));

        let self_approval = handle_request(
            &local_request(
                "POST",
                "/api/inspect",
                r#"{"executor_id":"local-inspector"}"#,
            ),
            &state,
        );
        assert!(self_approval.body.contains("\"verdict\":\"rejected\""));
        assert!(self_approval.body.contains("自己承認"));

        let bad_json = handle_request(&local_request("POST", "/api/inspect", "{"), &state);
        assert_eq!(bad_json.status, 400);
    }

    #[test]
    fn post_inspect_uses_newest_snapshot() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        fs::write(ws.join("note.txt"), "v1").unwrap();
        snapshot::create_snapshot(&ws, &ws.join(".hako-snapshots")).unwrap();
        let state = new_shared_state(&ws);
        fs::write(ws.join("note.txt"), "v2").unwrap();
        snapshot::create_snapshot(&ws, &ws.join(".hako-snapshots")).unwrap();
        fs::write(ws.join("note.txt"), "v3").unwrap();
        let response = handle_request(&local_request("POST", "/api/inspect", ""), &state);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"changed_file_count\":1"));
        assert!(response.body.contains("\"verdict\":\"approved\""));
    }

    #[test]
    fn post_inspect_without_snapshot_or_diff_handles_safely() {
        let layout = UiTestLayout::new();
        let ws = layout.workspace();
        let state = new_shared_state(&ws);
        let missing = handle_request(&local_request("POST", "/api/inspect", ""), &state);
        assert_eq!(missing.status, 400);
        assert!(missing.body.contains("\"ok\":false"));
        assert!(missing.body.contains("\"error\":"));

        snapshot::create_snapshot(&ws, &ws.join(".hako-snapshots")).unwrap();
        let empty = handle_request(&local_request("POST", "/api/inspect", "{}"), &state);
        assert_eq!(empty.status, 200);
        assert!(empty.body.contains("\"verdict\":\"approved\""));
        assert!(empty.body.contains("\"changed_file_count\":0"));
    }

    #[test]
    fn dashboard_shows_budget_watchdog_inspector_and_escapes_content() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        {
            let mut st = state.lock().unwrap();
            st.last_inspector_summary = Some("<script>alert(1)</script>\n秘密なし=OK".to_string());
            st.last_inspector_verdict = Some(InspectionVerdict::Rejected);
            st.board.working = "<img src=x onerror=alert(1)>".to_string();
            st.watchdog = TaskWatchdog::with_last_heartbeat(0, 60);
        }
        let response = handle_request(&local_request("GET", "/", ""), &state);
        assert_eq!(response.status, 200);
        let body = &response.body;
        assert!(body.contains("今日の残り回数"));
        assert!(body.contains("今日の残り金額"));
        assert!(body.contains("id=\"budget-runs-bar\""));
        assert!(body.contains("id=\"budget-yen-bar\""));
        assert!(body.contains("見守り状態"));
        assert!(body.contains("応答がないため一時停止中"));
        assert!(body.contains("変更の確認レポート"));
        assert!(body.contains("変更を確認する"));
        assert!(body.contains("data-recovery=\"retry\""));
        assert!(body.contains("data-recovery=\"change_instruction\""));
        assert!(body.contains("data-recovery=\"restore_and_exit\""));
        assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!body.contains("<script>alert(1)</script>"));
        assert!(body.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!body.contains("<img src=x"));
        assert!(body.contains("/api/recovery"));
        assert!(body.contains("/api/inspect"));
        assert!(!body.contains("innerHTML"));
        assert!(!body.contains("__WATCHDOG__"));
        assert!(!body.contains("__INSPECTOR_SUMMARY__"));
        let csp = response
            .headers
            .iter()
            .find(|(name, _)| *name == "Content-Security-Policy")
            .map(|(_, value)| *value)
            .expect("csp header");
        assert!(csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(csp.contains("connect-src 'self'"));
    }

    #[test]
    fn serves_http_over_tcp_socket() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            handle_connection(&mut stream, &server_state).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let request = format!(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        );
        client.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();

        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains("Content-Type: application/json; charset=utf-8"));
        assert!(response.contains("\"preset\":\"workspace_only\""));
    }

    fn roundtrip_raw(request: &[u8]) -> String {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = handle_connection(&mut stream, &server_state);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let _ = client.write_all(request);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        let _ = server.join();
        String::from_utf8_lossy(&response).to_string()
    }

    #[test]
    fn rejects_oversized_body_with_413() {
        let too_large = MAX_BODY_BYTES + 1;
        let request = format!(
            "POST /api/preset HTTP/1.1\r\nHost: 127.0.0.1:18420\r\nOrigin: http://127.0.0.1:18420\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            too_large
        );
        let response = roundtrip_raw(request.as_bytes());
        assert!(
            response.starts_with("HTTP/1.1 413 Payload Too Large"),
            "response={response}"
        );
        assert!(response.contains("X-Content-Type-Options: nosniff"));
        assert!(response.contains("X-Frame-Options: DENY"));
        assert!(response.contains("Cache-Control: no-store"));
    }

    #[test]
    fn rejects_invalid_host_header() {
        let request =
            b"GET /api/state HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n";
        let response = roundtrip_raw(request);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );
        assert!(response.contains("Host"));

        let missing_host = b"GET /api/state HTTP/1.1\r\nConnection: close\r\n\r\n";
        let response = roundtrip_raw(missing_host);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );
    }

    #[test]
    fn rejects_invalid_or_duplicate_content_length() {
        let bad = b"POST /api/preset HTTP/1.1\r\nHost: 127.0.0.1:18420\r\nOrigin: http://127.0.0.1:18420\r\nContent-Length: nope\r\nConnection: close\r\n\r\n{}";
        let response = roundtrip_raw(bad);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );

        let dup = b"POST /api/preset HTTP/1.1\r\nHost: 127.0.0.1:18420\r\nOrigin: http://127.0.0.1:18420\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let response = roundtrip_raw(dup);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );

        let negative = b"POST /api/preset HTTP/1.1\r\nHost: 127.0.0.1:18420\r\nOrigin: http://127.0.0.1:18420\r\nContent-Length: -1\r\nConnection: close\r\n\r\n";
        let response = roundtrip_raw(negative);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );
    }

    #[test]
    fn rejects_invalid_crlf_and_header_limits() {
        let bad_crlf =
            b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:18420\nConnection: close\r\n\r\n";
        let response = roundtrip_raw(bad_crlf);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );

        let mut many_headers = String::from("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:18420\r\n");
        for i in 0..70 {
            many_headers.push_str(&format!("X-H{i}: v\r\n"));
        }
        many_headers.push_str("\r\n");
        let response = roundtrip_raw(many_headers.as_bytes());
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "response={response}"
        );
    }

    #[test]
    fn sets_connection_timeouts_and_security_headers() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();
        // Close client to make server return after reading EOF (header incomplete).
        drop(client);
        let _ = handle_connection(&mut server_stream, &state);
        assert_eq!(server_stream.read_timeout().unwrap(), Some(IO_TIMEOUT));
        assert_eq!(server_stream.write_timeout().unwrap(), Some(IO_TIMEOUT));

        let response = handle_request(&local_request("GET", "/", ""), &state);
        let headers = &response.headers;
        assert!(headers
            .iter()
            .any(|(n, v)| *n == "X-Content-Type-Options" && *v == "nosniff"));
        assert!(headers
            .iter()
            .any(|(n, v)| *n == "X-Frame-Options" && *v == "DENY"));
        assert!(headers
            .iter()
            .any(|(n, v)| *n == "Cache-Control" && *v == "no-store"));
        assert!(headers.iter().any(|(n, _)| *n == "Content-Security-Policy"));
    }

    fn assert_security_headers(response: &HttpResponse, context: &str) {
        let has = |name: &str, expected: &str| {
            response
                .headers
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case(name) && *v == expected)
        };
        let has_name = |name: &str| {
            response
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
        };
        assert!(has("Cache-Control", "no-store"), "cache-control: {context}");
        assert!(
            has("X-Content-Type-Options", "nosniff"),
            "nosniff: {context}"
        );
        assert!(has("Referrer-Policy", "no-referrer"), "referrer: {context}");
        assert!(has("X-Frame-Options", "DENY"), "xfo: {context}");
        assert!(has_name("Content-Security-Policy"), "csp: {context}");
    }

    #[test]
    fn all_responses_include_security_headers_for_success_and_errors() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());

        let ok_html = handle_request(&local_request("GET", "/", ""), &state);
        assert_eq!(ok_html.status, 200);
        assert_security_headers(&ok_html, "html");

        let ok_json = handle_request(&local_request("GET", "/api/state", ""), &state);
        assert_eq!(ok_json.status, 200);
        assert_security_headers(&ok_json, "state");

        let not_found = handle_request(&local_request("GET", "/nope", ""), &state);
        assert_eq!(not_found.status, 404);
        assert_security_headers(&not_found, "404");
        assert!(not_found.body.contains("\"ok\":false"));

        let bad_method = handle_request(&local_request("PUT", "/api/state", ""), &state);
        assert_eq!(bad_method.status, 405);
        assert_security_headers(&bad_method, "405");

        let mut foreign = local_request("POST", "/api/estop", "");
        for (name, value) in &mut foreign.headers {
            if name == "origin" {
                *value = "http://evil.example".to_string();
            }
        }
        let csrf = handle_request(&foreign, &state);
        assert_eq!(csrf.status, 403);
        assert_security_headers(&csrf, "csrf");

        let bad_json = handle_request(&local_request("POST", "/api/preset", "{"), &state);
        assert_eq!(bad_json.status, 400);
        assert_security_headers(&bad_json, "bad-json");
    }

    #[test]
    fn rejects_invalid_methods_for_each_api_route() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        let get_only = ["/api/state"];
        for path in get_only {
            let res = handle_request(&local_request("POST", path, "{}"), &state);
            assert_eq!(res.status, 405, "path={path}");
            assert!(res.body.contains("HTTP メソッドは使えません"));
        }
        let post_only = [
            "/api/preset",
            "/api/estop",
            "/api/restore",
            "/api/check-impact",
            "/api/recovery",
            "/api/inspect",
        ];
        for path in post_only {
            let res = handle_request(&local_request("GET", path, ""), &state);
            assert_eq!(res.status, 405, "path={path}");
            assert!(res.body.contains("HTTP メソッドは使えません"));
            assert_security_headers(&res, path);
        }
    }

    #[test]
    fn dashboard_escapes_untrusted_status_and_board_fields() {
        let layout = UiTestLayout::new();
        let mut state = AppState::new(&layout.workspace());
        state.board.working = "<script>alert('x')</script>".to_string();
        state.board.reviewing = "<img src=x onerror=alert(1)>".to_string();
        state.board.waiting_user = "\" onload=bad".to_string();
        state.last_inspector_summary = Some("<b>unsafe</b>\nline2".to_string());

        let html = render_state_html(&state);
        assert!(html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;b&gt;unsafe&lt;/b&gt;"));
        assert!(!html.contains("<script>alert('x')</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("<b>unsafe</b>"));
    }

    #[test]
    fn unknown_path_returns_404_without_leaking_state() {
        let layout = UiTestLayout::new();
        let state = new_shared_state(&layout.workspace());
        for path in ["/missing", "/api/nope", "/../secret", "/index.html/"] {
            let res = handle_request(&local_request("GET", path, ""), &state);
            assert_eq!(res.status, 404, "path={path}");
            assert!(res.body.contains("\"ok\":false"));
            assert!(res.body.contains("ページが見つかりません"));
            assert_security_headers(&res, path);
        }
    }
}
