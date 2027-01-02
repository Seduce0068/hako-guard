# hako-guard

非エンジニア・AI 不慣れな一般ユーザー向けに、AI ハーネスの複雑さを完全に裏側へ隠蔽する **ローカル完結・単一バイナリ外部ガバナー（MVP）** です。

複雑な CLI・Git・Tunnel・OAuth・複数ハーネス設定を一切見せず、以下の最小コア 4 要素だけを日常語 UI で提供します。

## 最小コア 4 要素

1. **単一フォルダ隔離 ＋ 自動スナップショット**: 選んだ 1 フォルダの外は絶対に触らせず、作業開始前に自動で巻き戻し地点を作成します。
2. **Fail-Closed の最小 4 項目ゲート**: フォルダ外アクセス・外部送信・不可逆削除・秘密情報（API キー／秘密鍵／パスワード等）の混入を機械的に遮断します。
3. **ハードな緊急停止 ＋ 1 ボタン完全復元 ＋ 予算上限**: 途中停止した直後に作業開始前の状態へ丸ごと戻せます。1 日の上限回数・予算到達時は自動で停止し、エラー時は回数を消費しません。
4. **実行役／検査役の 2 役分離**: 実行コンテキストを持たない読み取り専用の検査役が変更差分を点検し、3 点（「壊していない」「指示通り」「秘密なし」）を日常語で報告します。

## 3分クイックスタート

前提: Rust (`cargo`) が入っていること。

```bash
# 1) テスト（任意）
cargo test

# 2) 作業フォルダを用意
mkdir -p ./demo-box

# 3) ローカルUIを起動（外部には公開しません）
cargo run -- serve --workspace ./demo-box --port 18420
```

ブラウザで `http://127.0.0.1:18420` を開くとローカル外部ガバナー UI が表示されます。

## まず覚えるCLI（日本語ガイダンス付き）

```bash
# 状態をひと目で確認（ワークスペース/予算/監査ログ/最新スナップショット）
cargo run -- status --workspace ./demo-box

# 最新の復元ポイントへ安全に戻す（Undo）
cargo run -- undo --workspace ./demo-box

# 復元ポイントを手動で作成 / 一覧 / 差分 / 復元
cargo run -- snapshot ./demo-box
cargo run -- snapshots ./demo-box
cargo run -- diff <SNAPSHOT_DIR> ./demo-box
cargo run -- restore <SNAPSHOT_DIR> ./demo-box

# 監査ログ確認 / ガバナー付きコマンド実行
cargo run -- log --limit 20 --file ./demo-box/.hako-audit/audit.jsonl
cargo run -- run --workspace ./demo-box --timeout 30 --auto-rollback -- <CMD> [ARGS...]
```

- `--help` で使い方を表示します（既定は日本語、`--lang ja` / `HAKO_GUARD_LANG=ja`）。
- エラー時は「次にどうすればよいか」の日本語ヒントを表示します（不明コマンド、復元失敗、予算超過/秘密検出/保護パス違反など）。

## 主な機能（M1〜M8 + M12）

- M1: 単一フォルダ隔離 + 自動スナップショット/復元
- M2: Fail-Closed 4項目ゲート（フォルダ外・外部送信・不可逆削除・秘密混入）
- M3: 緊急停止 + 1ボタン完全復元 + 予算上限
- M4: 実行役/検査役の2役分離（読み取り専用検査）
- M5: ローカルUI（状態表示・差分・監査ログ・復元導線）
- M6: 監査ログ（JSONL）とローテーション
- M7: ガバナー付きコマンド実行（timeout/auto-rollback）
- M8: 予算永続化・日次リセット・監査追跡
- M12: `status` / `undo` エイリアス、日本語ヒント、初心者ガイド

## ドキュメント

- [docs/beginner-guide.md](docs/beginner-guide.md): 非エンジニア向けの導入・日常操作・緊急停止/復元手順
- [docs/hako-guard-mvp.md](docs/hako-guard-mvp.md): MVP仕様メモ

## ライセンス

MIT
