# Event Publisher on AWS — エージェント向けガイド

このリポジトリは **WordPress プラグイン**です。エントリは `event-publisher-on-aws.php`（ヘッダーと bootstrap のみ）、実装は `src/` 配下です。エージェントの入力は主に `src/*.php` なので、ここに残った workaround が「正しいパターン」としてコピーされます（[Poteto pyramid](https://www.youtube.com/watch?v=O_zcc6Xl12g) の codebase 層）。

## 目的

投稿の公開・更新・削除時に Amazon EventBridge へ `PutEvents` する。管理画面でバス名・ソース・リージョン・送信モード等を設定する。

## アーキテクチャ（変更前に読む）

| 要素 | 役割 |
|------|------|
| `event-publisher-on-aws.php` | プラグインヘッダー・フック登録・`src/bootstrap.php` の読み込み |
| `src/imds.php` | IMDSv2 ヘルパー関数 |
| `src/lifecycle.php` | 有効化・無効化コールバック |
| `src/EventBridgePutEvents.php` | AWS 署名・HTTP・リトライ・PutEvents |
| `src/EventBridgePostEvents.php` | WP フック、設定画面、イベント組み立て・送信 |
| `tests/unit/` | Brain Monkey（WordPress なし） |
| `tests/integration/` | wp-env + 実 WP |

**境界**

- 本番コードに Composer の `require` は置かない（`require` は PHP バージョンのみ）。
- `vendor/` はリポジトリに含めない。配布物にも含めない。
- 新機能は **適切な `src/` ファイル** に置く。新規トップレベル PHP を増やさない（`src/bootstrap.php` 経由で読み込む）。
- AWS 呼び出しは `EventBridgePutEvents` 経由。管理画面は `EventBridgePostEvents`。
- 設定の上書きは `wp-config.php` の定数（`EVENT_BUS_NAME` 等）または `eventbridge_settings` オプション。

## エージェントがやってはいけないこと（スロップ源）

1. **composer.json の `require` にパッケージを足す** — 静的ゲートと CI が落ちる。
2. **依頼なくルートに README / 設計ドキュメントを増やす** — 根拠のない Markdown はエージェントが「恒久ルール」と誤読する。
3. **動かない理由をコメントだけで正当化する** — ルールは lint / テスト / 構造に落とす（`scripts/agent-check.sh`、Semgrep、PHPUnit）。
4. **ユニットテストでプラグインを読まずロジックを再実装する** — 既存の反パターン。新規テストは integration か、実際のクラス・メソッドを叩く。
5. **`exec` / `eval` 等** — 本番コードに追加しない。既存の `shell_exec` 経路は削除済み。
6. **本番 AWS への実送信を検証で行う** — `pre_http_request` フィクスチャ（`tests/fixtures/aws-responses.php`）を使う。

## 静的解析（コストが低い順）

```bash
npm run agent:check    # jq + 構造 + php -l（PHP がある場合）
composer lint          # php -l + PHPCS(security) + PHPStan（baseline 付き）
# CircleCI と同じ Semgrep（ローカルに semgrep がある場合）
semgrep scan --config p/default --config p/php --config semgrep/rules/agent-environment.yml .
```

ブランチでは `.circleci/config.yml` の `semgrep-scan`・`static-analysis`・`commitlint` と、対応範囲の両端 2 通りの PHPUnit が走る。main への push では PHP 8.5 × WordPress latest の 1 通りだけ、全 20 通りは週 1 回の schedule で走る。

## 検証（完了の定義）

Docker + wp-env が使える環境では **必ず** 次を実行してから PR を出す。

```bash
npm install
npm run test:setup
npm run test:unit
npm run test:integration
```

wp-env が使えない Cloud Agent では `npm run agent:check` を通し、PHP 変更時は CI の PHPUnit に委ねる。UI 挙動は `.cursor/skills/verify-event-publisher/` の feature map を参照。

## コミット

Conventional Commits（日本語件名可）。例: `feat: 予約投稿でもイベントを送る` / `chore: エージェント向け静的ゲートを追加`。

## 修正をルールに昇格する

レビューで同じ指摘が **2 回** 出たら、AGENTS.md の箇条書きではなく `semgrep/rules/` または `scripts/agent-check.sh` に移す（Encode lessons in structure）。