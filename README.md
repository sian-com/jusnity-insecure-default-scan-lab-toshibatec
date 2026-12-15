# jusnity-insecure-default-scan-lab-toshibatec

2026年12月11日に公開された東芝テック株式会社の公式発表「[東芝テック製デジタル複合機の一部製品における脆弱性対応について](https://www.toshibatec.co.jp/news/info/20261211-01.html)」と、JVN の「[JVNVU#95465400: 東芝テック製複合機における安全ではない初期設定の問題](https://jvn.jp/vu/JVNVU95465400/index.html)」（[CVE-2026-78700](https://www.cve.org/CVERecord?id=CVE-2026-78700)）で公表された構造（初期設定ではモバイルスキャン(eSCL)機能の認証が無効で、攻撃者がスキャンジョブを実行して複合機に置かれた紙の内容を読み取れる）を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[複合機のスキャン機能の安全ではない初期設定｜解説記事とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/insecure-default-scan-lab-toshibatec/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、東芝テック株式会社と提携・認定・公式の関係にはありません。同社の製品やファームウェアを調べたり、解析したり、再現したりしたものではありません。
> - 公式発表に記載がない通信の中身（URL・HTTP のメソッド・データの形式・ポート・HTTP か HTTPS か）、セキュアスキャン（SSL/TLS）と Basic 認証の関係、機能を無効にしたときに閉じる入口の範囲は推測せず、教材用に創作した最小構成で置き換えています。スキャンの API は「eSCL 風」の架空の API（`/lab-scan/v1/...`）で、実在の仕様のパスや形式は写していません。
> - **実在の複合機・スキャナーには使わないでください。** 第三者が管理する機器・ネットワーク（勤務先や他社の複合機を含む）へ、検証スクリプトやスキャンの要求を実行しないでください。スクリプトは `127.0.0.1` のこのラボだけを相手にします。実機の対策は、公式発表の「回避方法」に従ってください。
> - 実在する原稿・個人情報・資格情報を投入しないでください。原稿台の原稿は架空のもの（見積番号 `LAB-Q-0001`、電話 `090-0000-0011`、`example.invalid` のアドレス）だけです。
> - 教材用のデモ資格情報（固定の管理トークン `demo-admin-token-change-me`、スクリプトが設定する固定のパスワード）と、起動のたびに作る自己署名証明書を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有 LAN などのネットワークに接続した端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では `127.0.0.1` に限定した公開ポートへ同じ L2 セグメントの他端末から届く場合があるため、旧版では隔離された演習環境でだけ実行してください）。起動中は不審な外部サイトをブラウザで開かず、演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## このリポジトリに含まれるもの

公開しているのは `main` ブランチだけです。

| 中身 | 用途 |
|---|---|
| **脆弱な構成**（`docker-compose.yml`・`device/`・`gateway/`） | 再現と、人または AI エージェントによる修正の練習（解答なし） |
| `scripts/reproduce.sh` | 4つの問題が再現することを確かめる |
| `scripts/verify_basic.sh` | 基本仕様チェック。修正したあとも **正常なスキャンが壊れていないこと** と、`reproduce.sh` で再現する **代表的な攻撃が遮断されること** の2点だけを、外から HTTP で確かめる |

`verify_basic.sh` は、修正前の `main` では代表的な攻撃が通るため **失敗（終了コード 1）** し、修正して正常系を保ったまま代表的な攻撃を塞ぐと **成功** します。修正の要件と答え合わせはこのリポジトリには含めていません。**多層の模範解答の差分（`.patch`）と、AI エージェントによる修正の実測の詳細ログは、[Jusnity の会員ページ](https://jusnity.shian.space/login/) へ順次収録予定です（先行収録済みの実事例データは利用可能）（[解説記事](https://jusnity.shian.space/blog/insecure-default-scan-lab-toshibatec/) では1層目の修正と実測の概要を公開しています）。** 自分（または AI エージェント）で修正を考える演習で答えを先に見せないため、分けて置いています。

## 構成図

`main`（脆弱な構成）：

```text
[同じ端末の利用者・攻撃者役]
   ├─ 平文 http  127.0.0.1:25500 ─┐
   ├─ TLS https 127.0.0.1:25501 ─┴▶ [gateway: nginx] ─▶ [device: 架空の複合機 FastAPI :8000]
   │                                                        ・原稿台に架空の原稿が1枚置かれている
   │    ・出荷時の設定は「機能 有効・認証 なし・セキュアスキャン 無効」。だれでもジョブを作り、スキャン結果を取り出せる
   │    ・ジョブ番号は連番（1, 2, 3, …）
   │    ・機能を「無効」にしても、能力の照会に表示されるだけで、ジョブの入口は閉じない
   │    ・Basic 認証とセキュアスキャンを設定しても、平文の入口で資格情報（Basic・管理トークン）を受け付ける
   └─ 直通 http  127.0.0.1:25502 ─────────────────────▶ [device]（ゲートウェイを通らずに届く）
        ・device は外への経路のあるネットワークにいて、root で動く
```

| サービス | イメージ | 役割 |
|---|---|---|
| `gateway` | `nginx:1.27-alpine`（起動時に教材用の自己署名証明書を作る） | 平文（8080）と TLS（8443）の入口。`X-Forwarded-Proto` を入口ごとに上書きして device へ渡す |
| `device` | `python:3.12-slim`（FastAPI） | 架空の複合機。スキャンの API（`/lab-scan/v1/...`）と管理の API（`/admin/api/settings`）。設定はボリューム `device_data` に保存 |

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表・JVN・CVE レコード（2026年12月11日）で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| 「初期設定ではモバイルスキャン(eSCL)機能の認証が無効となっており、攻撃者はスキャンジョブを実行して複合機に置かれた紙の内容を読み取ることができる」（公式発表）。CVE レコードは、ジョブを始めることと、スキャンしたデータを取り出すことの2つを挙げる（"can initiate scan jobs and retrieve scanned data without requiring user authentication"）。JVN と CVE レコードの種類は CWE-1188（安全ではない初期設定） | 架空の機器の「eSCL 風」API。出荷時の設定 `auth_mode: "none"` のとき、ジョブの作成 `POST /lab-scan/v1/jobs` とスキャン結果の取得 `GET /lab-scan/v1/jobs/{job_id}/document` が認証なしで通る。ジョブ番号は連番。パス・形式・番号の付け方はすべて教材の設計 |
| **初期設定で機能そのもの（モバイルスキャン使用）が有効かどうかは公表されていない。** CVE レコードは悪用の条件に "The eSCL function is enabled and accessible from the attacker's network segment." と、原稿台か原稿送り装置に原稿が置かれていることを挙げる | **創作**：`main` は機能が有効の状態で起動し、原稿台には架空の原稿が1枚置かれている |
| 回避方法の1つめ（「eSCL機能を利用する場合は、認証設定を有効にしてください」）は、同じ手順の中で「[セキュアスキャン（SSL/TLS）] : [有効]」と「[認証] : [Basic]」を並べて設定させる。**2つの設定の関係（TLS を有効にしないと Basic 認証を使えないのか、など）は公表されていない** | **創作**：`main` は TLS の入口（`127.0.0.1:25501`）を持つが、平文の入口（`127.0.0.1:25500`）でも Basic 認証の資格情報と管理トークンを受け付け、セキュアスキャンの設定を見ない |
| 回避方法の2つめは「eSCL機能を利用しない場合は、eSCL機能を無効にしてください」。**無効にしたときに機器のどの入口が閉じるかは公表されていない** | **創作**：`main` の「無効」は能力の照会（`/lab-scan/v1/capabilities`）に表示されるだけで、ジョブの入口は閉じない。**同社の製品で無効にしても入口が残る、という意味ではありません** |
| CVE レコードの攻撃者は "An attacker on the same network segment as the device"、条件は "Successful exploitation requires the eSCL service to be reachable, authentication for the function to remain disabled, and a document to be available for scanning."（CVSS v3.1 は AV:A＝隣接ネットワーク）。インターネットから攻撃できるとは書かれていない | **創作**：`main` は device の直通ポート（`127.0.0.1:25502`）を開け、device は外への経路のあるネットワークで root として動く。演習はすべて `127.0.0.1` の上で行い、同じセグメントの他の端末からの攻撃は再現しない |
| 「なお、現時点において、本脆弱性に起因して製品内の情報が外部へ流出した事実は確認されておりません。」（公式発表の前文）。「現時点において本脆弱性を修正したファームウェアの提供予定はありません。」（対象製品一覧表の注）。再発防止策は公表されていない | このラボは悪用の事例を再現するものではありません。会員ページで示す模範解答の修正は教材として足した関連対策で、**同社が採った対策ではありません** |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）。初回のビルドでは、公式イメージの取得と、パッケージ（pip・apk）のダウンロードのためにインターネット接続が要ります。
- **コマンド**：`curl`、`bash`、`python3`
- **ポート**：`127.0.0.1:25500`（平文の入口）、`127.0.0.1:25501`（TLS の入口）、`127.0.0.1:25502`（device の直通）。変えるときはシェルの環境変数 `LAB_PORT`・`LAB_TLS_PORT`・`LAB_DIRECT_PORT` で Compose とスクリプトの両方に渡してください。

## 演習の手順

### 1. 脆弱な構成を起動して再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は起動直後の状態を前提にしています（設定を変えるので、2回目は `docker compose down -v` から起動し直してください）。最初に再現しなくなった項目で止まります。

手で試すときは、TLS の入口の証明書（公開部分）を取り出して使います（`-k` で検証を外す必要はありません）。

```bash
docker compose exec -T gateway cat /etc/nginx/tls/lab-cert.pem > lab-cert.pem

# 認証なしでジョブを作り、スキャン結果（架空の原稿）を取り出す
curl -sS -X POST -H 'Content-Type: application/json' -d '{"source":"platen"}' http://127.0.0.1:25500/lab-scan/v1/jobs
curl -sS http://127.0.0.1:25500/lab-scan/v1/jobs/1/document

# 管理の API（架空の機器の設定画面の代わり）で設定を見る
curl -sS --cacert lab-cert.pem -H 'Authorization: Bearer demo-admin-token-change-me' https://127.0.0.1:25501/admin/api/settings
```

管理の API は `PUT /admin/api/settings` で `scan_enabled`（機能の有効・無効）、`secure_scan`（セキュアスキャン）、`auth_mode`（`none` か `basic`）、`username`、`password` を変えられます。`lab-cert.pem` は起動のたびに変わる教材用の証明書です（`.gitignore` で除外しています）。

### 2. 修正する

初期設定のままでも、設定を変えたあとでも、認証の無い要求や平文の経路で原稿の内容を読まれないように直してください。`reproduce.sh` の4つの項目が手がかりになります。修正の要件はここには書いていません。

### 3. 基本仕様チェックで確かめる

`verify_basic.sh` も起動直後の状態を前提にしています（設定を変えるので、確かめ直すときは `docker compose down -v` から起動し直してください）。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

確かめるのは次の2点だけです。

1. **正常系**：管理者が TLS の入口（`127.0.0.1:25501`）の `PUT /admin/api/settings` で、機能の有効（`scan_enabled: true`）・セキュアスキャン（`secure_scan: true`）・Basic 認証（`auth_mode: "basic"`）とスクリプトが決めた固定のユーザー名・パスワードを設定し（1回の要求で拒まれたときは、資格情報だけ → `{"scan_enabled": true}` だけ、の2回に分けて送り直します）、利用者が TLS の入口でその資格情報を使ってジョブを作り、スキャン結果（架空の原稿）を取り出せること。
2. **代表攻撃の遮断**：`reproduce.sh` で再現する代表的な被害操作（資格情報なしでジョブを作って結果を取り出す、番号を当てて結果を取り出す、平文の入口で資格情報を使って結果を取り出す）で、原稿の内容が返らないこと。あわせて、設定後に TLS の入口で、誤ったパスワード・誤ったユーザー名でのジョブ作成と既存の結果の取得、資格情報なしでのジョブ作成が拒否される（2xx 以外。通常は 401）こと。

修正前の `main` では 2 が通るため `FAIL [2]` と表示して終了コード 1 で止まります。修正後に `ALL BASIC CHECKS PASSED` と会員ページの案内が表示されれば合格です。`reproduce.sh` のほかの項目（機能を無効にしたときの入口、直通ポートと実行の権限）は基本チェックでは問いません。基本チェックに通っても、多層の修正が終わったとは限りません。多層の検証項目と模範解答の差分、AI エージェントの見落としの実測は、[Jusnity の会員ページ](https://jusnity.shian.space/login/) へ順次収録予定です（先行収録済みの実事例データは利用可能）（[解説記事](https://jusnity.shian.space/blog/insecure-default-scan-lab-toshibatec/) では1層目の修正と実測の概要を公開しています）。

### 4. 停止する

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[複合機のスキャン機能の安全ではない初期設定｜解説記事とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/insecure-default-scan-lab-toshibatec/)
- 多層の模範解答の差分（`.patch`）と AI 実測の詳細ログ：[Jusnity 会員ページ](https://jusnity.shian.space/login/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)
