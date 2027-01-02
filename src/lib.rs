//! `hako-guard` は、ローカル作業フォルダ上で外部 AI/ツール実行を安全に統治するための
//! ゼロ依存 Rust ライブラリです。
//!
//! 主な機能:
//! - [`guard`] — Fail-Closed ポリシー評価（境界・モード・機密情報・確認付き外部送信）
//! - [`budget`] — 日次実行回数/変更行数の予算管理
//! - [`snapshot`] — 作業フォルダのスナップショット作成・差分・復元
//! - [`audit`] — JSONL 監査ログの追記・読取・ローテーション
//! - [`inspector`] — 変更検査（テスト/依存/シークレット/破壊的変更）
//! - [`runner`] — ガード付きコマンド実行オーケストレーション
//! - [`escape_hatch`] — ウォッチドッグと復旧状態機械
//! - [`ui`] — ローカル HTTP UI

/// 監査ログ（JSONL）の記録・読取・ローテーション。
pub mod audit;
/// 日次予算（実行回数/変更行数）の管理。
pub mod budget;
/// シェル補完スクリプト（bash / zsh / fish）の生成。
pub mod completions;
/// 設定ファイルの読込・保存・初期化・診断。
pub mod config;
/// ウォッチドッグと復旧フローの状態機械。
pub mod escape_hatch;
/// Fail-Closed ポリシー評価と作業フォルダ境界チェック。
pub mod guard;
/// 変更差分に対する安全検査レポート生成。
pub mod inspector;
/// ガード・予算・監査・スナップショットを統合したコマンド実行。
pub mod runner;
/// 作業フォルダのスナップショット作成・差分・復元。
pub mod snapshot;
/// 秘密情報をマスクしたサポートバンドル出力。
pub mod support;
/// ローカル専用の最小 HTTP UI。
pub mod ui;
