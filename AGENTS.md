# AGENTS.md

## プロジェクト方針

`hako-guard` は、非エンジニア向け「完全隠蔽ローカル外部ガバナー」のゼロ依存 Rust 単一バイナリ試作リポジトリです。

- **ゼロ外部クレート方針（MVP 期間）**: 標準ライブラリ (`std`) のみでビルド・テストが完結する構成を維持する。
- **外部公開インフラ持ち込み禁止**: Cloudflare Tunnel・OAuth・独自ドメイン・マルチハーネス CLI 連携・Git 概念の UI 露出を持ち込まない。ローカル `127.0.0.1` 完結を厳守する。
- **UI 安全性**: HTML 出力では `.innerHTML` を使わず、`textContent` / DOM 生成または厳格な HTML エスケープを徹底し、外部 CDN を一切読み込まない。

## PR・マージ規約

- PR 作成時は PR 本文に必ず `Author-Harness: <harness>`（DS Bot の場合は `Author-Harness: ds-bot` または `dsh`）を記載する。
- 自己マージ・`--admin`・`--amend`・force-push は禁止。PR は作成して CI グリーン確認までで止める。
- すべての変更で `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test` を通過させる。

## ロードマップ（優先順）

1. **M1（Guard 堅牢化）**: symlink 脱出対策・Windows/Unix 混在パス対策・秘密情報パターン拡充（AWS / GitHub / Stripe / PEM / JWT 等）と境界ケース単体テスト。
2. **M2（Snapshot / Undo 実運用化）**: 差分サマリー（追加・変更・削除ファイル一覧）・複数世代管理・世代上限自動クリーンアップ・緊急停止連動の原子的復元。
3. **M3（ローカル UI API 接続）**: `POST /api/preset`・`POST /api/estop`・`POST /api/restore`・`POST /api/check-impact`・`GET /api/state`（JSON）を実装し、UI からリアルタイム操作可能にする（CSRF/Origin ヘッダ検証付き）。
4. **M4（Escape Hatch ＆ 予算永続化）**: 一定時間無応答での自動一時停止・3 択リカバリ API・秘密情報を自動マスクした診断ログ出力・日次予算のローカル JSON 永続化。
5. **M5（実行役／検査役の 2 役分離モック＆インターフェース）**: 読み取り専用検査役トレイトと「壊していない・指示通り・秘密なし」の 3 点完了レポート生成。
