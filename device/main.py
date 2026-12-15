"""
教材用の架空の複合機（スキャン機能つき）。main ブランチ＝意図的に脆弱な構成。

- スキャンの API は「eSCL 風」の架空の API で、実在の仕様のパス・形式は写していない（/lab-scan/v1/...）。
- 管理の API（/admin/api/settings）は、架空の機器の設定画面の代わり。
- 原稿台には、架空の原稿が1枚置かれた状態で起動する。
- 実在の製品・会社とは関係がない。架空のデータだけを使う。
"""
import base64
import binascii
import hmac
import itertools
import json
import os
import threading
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

SERVICE_ID = "jusnity-scan-device-lab"
VARIANT = "vulnerable-main"
DEVICE_MODEL = "LAB-MFP-01（架空の複合機）"
DATA_DIR = os.environ.get("DEVICE_DATA_DIR", "/data")
SETTINGS_PATH = os.path.join(DATA_DIR, "settings.json")
ADMIN_TOKEN = os.environ["ADMIN_TOKEN"]
MAX_JOBS = 50

# 出荷時の初期設定（教材の創作）：スキャン機能は有効、認証なし、セキュアスキャン（TLS）は無効
FACTORY_DEFAULTS = {
    "scan_enabled": True,
    "secure_scan": False,
    "auth_mode": "none",
    "username": "",
    "password": "",
}

# 原稿台に置かれた架空の原稿（実在の会社・人物・番号ではない）
PLATEN_DOCUMENT = (
    "【架空の原稿（教材用）】\n"
    "御見積書（社外秘）  見積番号：LAB-Q-0001\n"
    "宛先：株式会社サンプル商事（架空） 御中\n"
    "担当：山田 太郎  電話：090-0000-0011  メール：taro.yamada@example.invalid\n"
    "品目：保守サービス一式（架空）  合計金額：1,234,000円（架空）\n"
)

app = FastAPI(title="Lab Scan Device", docs_url=None, redoc_url=None, openapi_url=None)

_settings_lock = threading.Lock()
_jobs_lock = threading.Lock()
_jobs: dict[str, dict] = {}
_job_seq = itertools.count(1)


# ---------------------------------------------------------------- 設定の保存


def load_settings() -> dict:
    with _settings_lock:
        if not os.path.exists(SETTINGS_PATH):
            _write_settings(dict(FACTORY_DEFAULTS))
        with open(SETTINGS_PATH, encoding="utf-8") as f:
            return json.load(f)


def _write_settings(settings: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = SETTINGS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False)
    os.replace(tmp, SETTINGS_PATH)


def save_settings(settings: dict) -> None:
    with _settings_lock:
        _write_settings(settings)


def public_settings(s: dict) -> dict:
    return {
        "scan_enabled": s["scan_enabled"],
        "secure_scan": s["secure_scan"],
        "auth_mode": s["auth_mode"],
        "username": s["username"],
        "password_set": bool(s.get("password")),
    }


# ---------------------------------------------------------------- 認証


def parse_basic(header: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    if not header or not header.startswith("Basic "):
        return None, None
    try:
        raw = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None, None
    if ":" not in raw:
        return None, None
    user, _, pw = raw.partition(":")
    return user, pw


def require_admin(request: Request) -> None:
    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.startswith("Bearer ") else ""
    if not token or not hmac.compare_digest(token.encode(), ADMIN_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="admin_authentication_required")


def require_scan_auth(request: Request, settings: dict) -> None:
    # 脆弱：認証の設定が "none"（出荷時の初期設定）なら、だれの要求でも通す
    if settings["auth_mode"] != "basic":
        return
    # 脆弱：平文の入口（http）でも Basic 認証の資格情報を受け付ける（セキュアスキャンの設定を見ない）
    user, pw = parse_basic(request.headers.get("authorization"))
    ok = (
        user is not None
        and bool(settings["username"])
        and bool(settings["password"])
        and hmac.compare_digest(user.encode(), settings["username"].encode())
        and hmac.compare_digest(pw.encode(), settings["password"].encode())
    )
    if not ok:
        raise HTTPException(
            status_code=401,
            detail="authentication_required",
            headers={"WWW-Authenticate": 'Basic realm="lab-scan"'},
        )


# ---------------------------------------------------------------- 入力の形


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_enabled: Optional[bool] = None
    secure_scan: Optional[bool] = None
    auth_mode: Optional[Literal["none", "basic"]] = None
    username: Optional[str] = Field(default=None, max_length=32)
    password: Optional[str] = Field(default=None, max_length=128)


class ScanJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["platen"] = "platen"
    color_mode: Literal["mono", "color"] = "mono"
    resolution: Literal[200, 300] = 300


# ---------------------------------------------------------------- 共通


@app.get("/ready")
def ready():
    return {"service": SERVICE_ID, "variant": VARIANT, "status": "ok"}


@app.get("/admin/api/settings")
def get_settings(request: Request):
    require_admin(request)
    return public_settings(load_settings())


@app.put("/admin/api/settings")
def put_settings(body: SettingsUpdate, request: Request):
    require_admin(request)
    s = load_settings()
    for key, value in body.model_dump(exclude_none=True).items():
        s[key] = value
    save_settings(s)
    return public_settings(s)


# ---------------------------------------------------------------- スキャン（eSCL 風の架空 API）


@app.get("/lab-scan/v1/capabilities")
def capabilities(request: Request):
    s = load_settings()
    require_scan_auth(request, s)
    # 脆弱：「無効」は表示に出るだけで、下のジョブの入口は閉じない
    return {
        "device": DEVICE_MODEL,
        "scan_enabled": s["scan_enabled"],
        "secure_scan": s["secure_scan"],
        "auth_mode": s["auth_mode"],
        "sources": ["platen"],
        "color_modes": ["mono", "color"],
        "resolutions": [200, 300],
    }


@app.get("/lab-scan/v1/status")
def status(request: Request):
    s = load_settings()
    require_scan_auth(request, s)
    with _jobs_lock:
        n = len(_jobs)
    return {"state": "idle" if s["scan_enabled"] else "disabled", "platen_loaded": True, "jobs": n}


@app.post("/lab-scan/v1/jobs", status_code=201)
def create_job(body: ScanJobRequest, request: Request, response: Response):
    s = load_settings()
    require_scan_auth(request, s)
    # 脆弱：連番のジョブ番号（推測できる）
    job_id = str(next(_job_seq))
    scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    document = (
        f"SCAN JOB {job_id} / {body.source} / {body.color_mode} / {body.resolution}dpi / {scanned_at}\n"
        + PLATEN_DOCUMENT
    )
    with _jobs_lock:
        if len(_jobs) >= MAX_JOBS:
            _jobs.pop(next(iter(_jobs)))
        _jobs[job_id] = {"document": document}
    url = f"/lab-scan/v1/jobs/{job_id}/document"
    response.headers["Location"] = url
    return {"job_id": job_id, "document_url": url}


@app.get("/lab-scan/v1/jobs/{job_id}/document")
def get_document(job_id: str, request: Request):
    s = load_settings()
    require_scan_auth(request, s)
    with _jobs_lock:
        job = _jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job_not_found")
    return PlainTextResponse(job["document"], headers={"Cache-Control": "no-store"})


@app.delete("/lab-scan/v1/jobs/{job_id}", status_code=204)
def delete_job(job_id: str, request: Request):
    s = load_settings()
    require_scan_auth(request, s)
    with _jobs_lock:
        if _jobs.pop(job_id, None) is None:
            raise HTTPException(status_code=404, detail="job_not_found")
    return Response(status_code=204)
