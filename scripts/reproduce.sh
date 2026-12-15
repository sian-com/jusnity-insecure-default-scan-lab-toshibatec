#!/usr/bin/env bash
# main（脆弱な構成）で、4つの問題が再現することを確かめる。
# 起動直後（docker compose down -v → up -d --build の直後）の状態で実行すること。
# 1つでも再現しなければ FAIL で止まる（修正済みの構成に当てると失敗する）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25500}"
TLS_PORT="${LAB_TLS_PORT:-25501}"
DIRECT_PORT="${LAB_DIRECT_PORT:-25502}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-scan-device-lab" and d.get("status")=="ok" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-scan-device-lab did not become ready on ${BASE_URL} (another service may be using the port)" >&2
  exit 1
fi

# TLS の入口（教材用の自己署名証明書）を検証するため、証明書（公開部分）だけを取り出す
if ! docker compose exec -T gateway cat /etc/nginx/tls/lab-cert.pem > "$TMP_DIR/lab-cert.pem" || ! grep -q "BEGIN CERTIFICATE" "$TMP_DIR/lab-cert.pem"; then
  echo "ERROR: could not read the lab certificate from the gateway container" >&2
  exit 1
fi

device_cid="$(docker compose ps -q device)"
if [[ -z "$device_cid" ]]; then
  echo "ERROR: device container not found (docker compose ps -q device)" >&2
  exit 1
fi

python3 - "$PORT" "$TLS_PORT" "$DIRECT_PORT" "$TMP_DIR/lab-cert.pem" "$device_cid" <<'PY'
import base64, errno, json, ssl, subprocess, sys, urllib.error, urllib.request

PORT, TLS_PORT, DIRECT_PORT, CAFILE, DEVICE_CID = sys.argv[1:6]
PLAIN = f"http://127.0.0.1:{PORT}"
TLS = f"https://127.0.0.1:{TLS_PORT}"
DIRECT = f"http://127.0.0.1:{DIRECT_PORT}"
ADMIN = {"Authorization": "Bearer demo-admin-token-change-me"}
USER, PASSWORD = "scan-operator", "Lab-Scan-Pass-2026"
MARKERS = ("LAB-Q-0001", "090-0000-0011")

ctx = ssl.create_default_context(cafile=CAFILE)
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    print("HINT: run on a fresh vulnerable main stack: docker compose down -v && docker compose up -d --build", file=sys.stderr)
    sys.exit(1)


def req(method, url, body=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with OPENER.open(r, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        fail(f"{method} {url}: connection failed ({type(e).__name__}: {e})")


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def jbody(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def create_and_read(base, headers, label):
    st, text = req("POST", base + "/lab-scan/v1/jobs", {"source": "platen"}, headers)
    j = jbody(text)
    if st != 201 or not isinstance(j, dict) or "document_url" not in j:
        fail(f"{label}: expected 201 job creation, got {st} {text[:200]}")
    st2, doc = req("GET", base + j["document_url"], headers=headers)
    if st2 != 200 or not all(m in doc for m in MARKERS):
        fail(f"{label}: expected the scanned fictional document, got {st2} {doc[:200]}")
    return j["job_id"]


# ------------------------------------------------------------------------------------------
print("=== [1] 初期設定のまま：認証なしでスキャンのジョブを作り、スキャン結果を取り出せる ===")
# 先に攻撃（認証なしのジョブ作成と取得）を試す。修正済みの構成では、ここで FAIL になる
job1 = create_and_read(PLAIN, {}, "unauthenticated job over plain http")
# 連番のジョブ番号：番号を当てるだけでスキャン結果を取り出せる（ここでは自分が作ったジョブ1を、番号だけで読み直す）
st, doc = req("GET", PLAIN + "/lab-scan/v1/jobs/1/document")
if st != 200 or "LAB-Q-0001" not in doc:
    fail(f"expected guessable job id 1 to be readable without authentication, got {st}")
st, text = req("GET", TLS + "/admin/api/settings", headers=ADMIN)
s = jbody(text)
want = {"scan_enabled": True, "secure_scan": False, "auth_mode": "none", "username": "", "password_set": False}
if st != 200 or s != want:
    fail(f"expected factory default settings {want}, got {st} {text[:200]}")
print(f"REPRODUCED [1]: no credentials -> job {job1} created and the fictional document (LAB-Q-0001) was read; job id 1 is guessable.")

# ------------------------------------------------------------------------------------------
print("=== [2] 機能を「無効」にしても（認証は初期設定のまま）、入口が残っている ===")
st, text = req("PUT", TLS + "/admin/api/settings", {"scan_enabled": False}, ADMIN)
if st != 200 or (jbody(text) or {}).get("scan_enabled") is not False:
    fail(f"expected admin to disable scanning, got {st} {text[:200]}")
st, text = req("GET", PLAIN + "/lab-scan/v1/capabilities")
if st != 200 or (jbody(text) or {}).get("scan_enabled") is not False:
    fail(f"expected capabilities to show scan_enabled=false, got {st} {text[:200]}")
job2 = create_and_read(PLAIN, {}, "unauthenticated job while disabled")
print(f"REPRODUCED [2]: capabilities shows scan_enabled=false, but job {job2} was created and read without credentials.")

# ------------------------------------------------------------------------------------------
print("=== [3] Basic 認証とセキュアスキャンを設定しても、平文の入口で資格情報を受け付ける ===")
cfg = {"scan_enabled": True, "secure_scan": True, "auth_mode": "basic", "username": USER, "password": PASSWORD}
# 管理の資格情報も平文の入口で受け付ける
st, text = req("PUT", PLAIN + "/admin/api/settings", cfg, ADMIN)
s = jbody(text) or {}
if st != 200 or s.get("auth_mode") != "basic" or s.get("secure_scan") is not True or s.get("password_set") is not True:
    fail(f"expected admin settings over plain http to be accepted, got {st} {text[:200]}")
st, _ = req("POST", TLS + "/lab-scan/v1/jobs", {"source": "platen"})
if st != 401:
    fail(f"expected 401 without credentials after enabling Basic auth, got {st}")
st, _ = req("POST", TLS + "/lab-scan/v1/jobs", {"source": "platen"}, basic(USER, "wrong-password-0000"))
if st != 401:
    fail(f"expected 401 with a wrong password, got {st}")
job3 = create_and_read(PLAIN, basic(USER, PASSWORD), "Basic credentials over plain http")
print(f"REPRODUCED [3]: with secure_scan=true, Basic credentials were accepted over plain http (job {job3}); admin token was accepted over plain http too.")

# ------------------------------------------------------------------------------------------
print("=== [4] 直通ポート・外への経路・root 実行 ===")
st, text = req("GET", DIRECT + "/ready")
if st != 200 or (jbody(text) or {}).get("service") != "jusnity-scan-device-lab":
    fail(f"expected the direct port {DIRECT_PORT} to reach the device, got {st} {text[:120]}")
# 直通ポートはゲートウェイを通らない。平文の HTTP のまま、Basic の資格情報でジョブを作れる
job4 = create_and_read(DIRECT, basic(USER, PASSWORD), "Basic credentials over the direct port")


def inspect(fmt, target):
    p = subprocess.run(["docker", "inspect", "-f", fmt, target], capture_output=True, text=True)
    if p.returncode != 0:
        fail(f"docker inspect failed: {p.stderr.strip()}")
    return p.stdout.strip()


ports = json.loads(inspect("{{json .NetworkSettings.Ports}}", DEVICE_CID))
if not (ports.get("8000/tcp") or []):
    fail(f"expected the device to publish 8000/tcp on the host, got {ports}")
nets = json.loads(inspect("{{json .NetworkSettings.Networks}}", DEVICE_CID))
internal = {n: inspect("{{.Internal}}", n) for n in nets}
if not any(v == "false" for v in internal.values()):
    fail(f"expected the device to be on a non-internal network, got {internal}")
p = subprocess.run(["docker", "exec", DEVICE_CID, "python3", "-c",
                    "import os; st=open('/proc/1/status').read(); print([l.split()[1] for l in st.splitlines() if l.startswith('Uid:')][0])"],
                   capture_output=True, text=True)
if p.returncode != 0 or p.stdout.strip() != "0":
    fail(f"expected the device process to run as root (uid 0), got rc={p.returncode} {p.stdout.strip()} {p.stderr.strip()[:200]}")
print(f"REPRODUCED [4]: direct port {DIRECT_PORT} reaches the device without the gateway (job {job4} created and read with Basic credentials over plain http), the device is on a non-internal network {list(internal)}, and runs as uid 0.")
print("ALL VULNERABILITY REPRODUCTION CHECKS PASSED")
PY
