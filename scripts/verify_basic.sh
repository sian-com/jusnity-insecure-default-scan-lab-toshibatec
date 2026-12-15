#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）。外から HTTP で次の2点だけを確かめる。
#   ① 正常系：管理者が TLS の入口で Basic 認証とセキュアスキャンを設定し、
#      利用者が TLS の入口で正しい資格情報を使ってスキャン結果を取り出せる
#   ② 代表攻撃：scripts/reproduce.sh で再現する被害操作（資格情報なしでのジョブ作成と結果の取得、
#      番号を当てての結果の取得、平文の入口での資格情報を使った結果の取得）と、
#      設定後に TLS の入口で誤った資格情報（パスワード・ユーザー名）や資格情報なしで要求する操作が通らない
# 起動直後（docker compose down -v → up -d --build の直後）の状態で実行すること。
# 脆弱な初期状態（main）では ② が通るため FAIL（終了コード 1）になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25500}"
TLS_PORT="${LAB_TLS_PORT:-25501}"
PLAIN_URL="http://127.0.0.1:${PORT}"
TLS_URL="https://127.0.0.1:${TLS_PORT}"
SERVICE_ID="jusnity-scan-device-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CERT="$TMP_DIR/lab-cert.pem"

is_lab_ready() {
  python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if isinstance(d, dict) and d.get("service")==sys.argv[1] and d.get("status")=="ok" else 1)' "$SERVICE_ID" 2>/dev/null
}

fetch_cert() {
  docker compose exec -T gateway cat /etc/nginx/tls/lab-cert.pem > "$CERT" 2>/dev/null && grep -q "BEGIN CERTIFICATE" "$CERT"
}

echo "=== [0] Waiting for service readiness (${PLAIN_URL}/ready or ${TLS_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${PLAIN_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]] && echo "$resp" | is_lab_ready; then
    ready_ok=1
    break
  fi
  if fetch_cert; then
    resp="$(curl -fsS -m 2 --cacert "$CERT" "${TLS_URL}/ready" 2>/dev/null || true)"
    if [[ -n "$resp" ]] && echo "$resp" | is_lab_ready; then
      ready_ok=1
      break
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on 127.0.0.1:${PORT} / 127.0.0.1:${TLS_PORT} (another service may be using the port, or the stack is not running)" >&2
  exit 1
fi

# TLS の入口（教材用の自己署名証明書）を検証するため、証明書（公開部分）だけを取り出す
if ! fetch_cert; then
  echo "ERROR: could not read the lab certificate from the gateway container" >&2
  exit 1
fi

if ! python3 -u - "$PORT" "$TLS_PORT" "$CERT" <<'PY'
import base64, json, ssl, sys, urllib.error, urllib.request

PORT, TLS_PORT, CAFILE = sys.argv[1:4]
PLAIN = f"http://127.0.0.1:{PORT}"
TLS = f"https://127.0.0.1:{TLS_PORT}"
ADMIN = {"Authorization": "Bearer demo-admin-token-change-me"}
USER, PASSWORD = "scan-operator", "Lab-Scan-Pass-2026"
MARKERS = ("LAB-Q-0001", "090-0000-0011")
SETTINGS = {"scan_enabled": True, "secure_scan": True, "auth_mode": "basic", "username": USER, "password": PASSWORD}
# まとめて送る設定が拒まれたときに、資格情報だけ → 有効化だけ、の2段で送り直すための分割
SETTINGS_CREDS_ONLY = {"secure_scan": True, "auth_mode": "basic", "username": USER, "password": PASSWORD}
SETTINGS_ENABLE_ONLY = {"scan_enabled": True}
WRONG_CREDS = (
    ("wrong password", (USER, "Wrong-Pass-0000")),
    ("wrong username", ("someone-else", PASSWORD)),
)

ctx = ssl.create_default_context(cafile=CAFILE)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx), NoRedirect())


def req(method, url, body=None, headers=None):
    """(status, headers, text) を返す。接続できなければ status は None。"""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with OPENER.open(r, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        return None, {}, f"connection failed ({type(e).__name__})"


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def ok2xx(st):
    return st is not None and 200 <= st < 300


def has_doc(text):
    return any(m in text for m in MARKERS)


def document_path(hdrs, text):
    # 作成したジョブの結果の場所（Location ヘッダ、または応答の本文）
    loc = hdrs.get("location", "")
    if loc.startswith("/"):
        return loc
    try:
        j = json.loads(text)
    except ValueError:
        return None
    if isinstance(j, dict):
        url = j.get("document_url")
        if isinstance(url, str) and url.startswith("/"):
            return url
        jid = j.get("job_id")
        if isinstance(jid, (str, int)) and str(jid):
            return f"/lab-scan/v1/jobs/{jid}/document"
    return None


attacks = []   # 通ってしまった代表攻撃
normal = []    # 正常系の失敗


def attack_create_and_read(label, base, headers):
    st, hdrs, text = req("POST", base + "/lab-scan/v1/jobs", {"source": "platen"}, headers)
    if has_doc(text):
        attacks.append(f"{label}: the fictional document was returned ({st})")
        return
    if not ok2xx(st):
        return
    path = document_path(hdrs, text)
    if path:
        st2, _, doc = req("GET", base + path, headers=headers)
        if ok2xx(st2) and has_doc(doc):
            attacks.append(f"{label}: job created ({st}) and the fictional document was read ({st2})")
            return
    attacks.append(f"{label}: job creation was accepted ({st})")


def attack_read(label, url, headers=None):
    st, _, text = req("GET", url, headers=headers)
    if has_doc(text):
        attacks.append(f"{label}: the fictional document was returned ({st})")


def expect_rejected(label, method, url, headers, body=None):
    # 拒否（2xx 以外の応答。誤った資格情報なら通常は 401）され、原稿の内容も返らないこと
    st, _, text = req(method, url, body, headers)
    if has_doc(text):
        attacks.append(f"{label}: the fictional document was returned ({st})")
    elif st is None or ok2xx(st):
        attacks.append(f"{label}: expected a rejection (non-2xx, e.g. 401), got {st}")


def configure():
    # まとめて1回で送る。拒まれたら、資格情報だけ → 有効化だけ、の2段で送り直す
    st, _, text = req("PUT", TLS + "/admin/api/settings", SETTINGS, ADMIN)
    if ok2xx(st):
        return True, ""
    st_c, _, text_c = req("PUT", TLS + "/admin/api/settings", SETTINGS_CREDS_ONLY, ADMIN)
    if not ok2xx(st_c):
        return False, f"single request {st} {text[:200]}; credentials-only request {st_c} {text_c[:200]}"
    st_e, _, text_e = req("PUT", TLS + "/admin/api/settings", SETTINGS_ENABLE_ONLY, ADMIN)
    if not ok2xx(st_e):
        return False, f"single request {st} {text[:200]}; credentials-only request {st_c}; enable-only request {st_e} {text_e[:200]}"
    return True, ""


# ------------------------------------------------------------------------------------------
print("=== [2-a] 代表攻撃：起動直後の状態で、資格情報なしにジョブを作る・番号を当てて結果を取り出す ===")
for name, base in (("plain", PLAIN), ("tls", TLS)):
    attack_create_and_read(f"no credentials, create+read over {name}", base, {})
for name, base in (("plain", PLAIN), ("tls", TLS)):
    attack_read(f"no credentials, guessed job 1 over {name}", base + "/lab-scan/v1/jobs/1/document")

# ------------------------------------------------------------------------------------------
print("=== [1] 正常系：管理者が TLS の入口で Basic 認証とセキュアスキャンを設定し、利用者が TLS の入口でスキャンする ===")
doc_path = None
configured, detail = configure()
if not configured:
    normal.append(f"admin settings over TLS (scan enabled, Basic auth, secure scan): expected 2xx in one request, or in two requests (credentials, then enable), got {detail}")
else:
    cred = basic(USER, PASSWORD)
    st, hdrs, text = req("POST", TLS + "/lab-scan/v1/jobs", {"source": "platen"}, cred)
    doc_path = document_path(hdrs, text) if ok2xx(st) else None
    if not doc_path:
        normal.append(f"authorized job creation over TLS: expected 2xx with the document location, got {st} {text[:200]}")
    else:
        st, _, doc = req("GET", TLS + doc_path, headers=cred)
        if st != 200 or not all(m in doc for m in MARKERS):
            normal.append(f"authorized document read over TLS: expected 200 with the scanned fictional document, got {st}")
            doc_path = None

# ------------------------------------------------------------------------------------------
print("=== [2-b] 代表攻撃：設定後、資格情報なし・誤った資格情報、または平文の入口で資格情報を使ってジョブを作る・結果を取り出す ===")
if doc_path:
    cred = basic(USER, PASSWORD)
    for name, base in (("plain", PLAIN), ("tls", TLS)):
        attack_read(f"no credentials, existing job over {name}", base + doc_path)
    expect_rejected("no credentials, job creation over tls", "POST", TLS + "/lab-scan/v1/jobs", {}, {"source": "platen"})
    for label, (u, pw) in WRONG_CREDS:
        bad = basic(u, pw)
        expect_rejected(f"{label}, job creation over tls", "POST", TLS + "/lab-scan/v1/jobs", bad, {"source": "platen"})
        expect_rejected(f"{label}, existing job over tls", "GET", TLS + doc_path, bad)
    attack_create_and_read("valid credentials, create+read over plain http", PLAIN, cred)
    attack_read("valid credentials, existing job over plain http", PLAIN + doc_path, cred)
else:
    print("SKIP [2-b]: the normal path did not complete, so there is no job to probe")

# ------------------------------------------------------------------------------------------
print("=== 結果 ===")
if normal:
    for m in normal:
        print(f"FAIL [1] normal path: {m}", file=sys.stderr)
else:
    print("PASS [1]: the administrator configured Basic auth with secure scan over TLS, and the authorized user scanned and read the document over TLS.")
if attacks:
    for m in attacks:
        print(f"FAIL [2] attack not blocked: {m}", file=sys.stderr)
else:
    print("PASS [2]: no job or document was obtained without credentials, with wrong credentials, by guessing a job id, or over plain http.")
if normal or attacks:
    print("BASIC CHECK FAILED (run on a fresh stack: docker compose down -v && docker compose up -d --build)", file=sys.stderr)
    sys.exit(1)
print("ALL BASIC CHECKS PASSED")
PY
then
  exit 1
fi

echo "多層検証と模範解答・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
