"""
REMEDIATED SECURE APPLICATION (Post-Audit)
------------------------------------------
Target: Python / FastAPI Employee Notes & Diagnostics Portal
Remediation Highlights:
  - Parameterized SQLite queries (prevents CWE-89 SQL Injection)
  - Env-sourced secret & salted scrypt password hashing + HMAC-signed bearer tokens (CWE-798, CWE-328)
  - Strict ownership/authorization checks & minimal DTO responses (CWE-639, CWE-200)
  - shell=False + strict regex allowlist for host diagnostics (CWE-78)
  - Path canonicalization & base-directory containment check (CWE-22)
  - yaml.safe_load() for configuration parsing (CWE-502)
  - html.escape() output encoding on HTML responses (CWE-79)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
# Subprocess is used strictly with shell=False and validated allowlist arguments.
import subprocess  # nosec B404
from pathlib import Path
from typing import Optional

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="Employee Portal (Remediated / Secure)")

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("PORTAL_DB_PATH", str(BASE_DIR / "portal_secure.db")))
FILES_DIR = Path(os.getenv("PORTAL_FILES_DIR", str(BASE_DIR / "shared_files"))).resolve()

# Fix CWE-798: Load signing secret from environment; generate ephemeral random fallback for local dev/tests.
_EPHEMERAL_DEV_SECRET = secrets.token_bytes(32)

HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")


def _get_signing_key() -> bytes:
    env_secret = os.getenv("PORTAL_SECRET_KEY")
    if env_secret:
        return env_secret.encode("utf-8")
    return _EPHEMERAL_DEV_SECRET


def get_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, content TEXT)"
    )
    conn.commit()
    conn.close()


# Fix CWE-328: Use salted scrypt KDF instead of unsalted MD5.
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}:{derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return hmac.compare_digest(derived, expected)


def create_access_token(user_id: int, username: str, role: str) -> str:
    payload = json.dumps({"sub": user_id, "username": username, "role": role}, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload).decode("ascii")
    sig = hmac.new(_get_signing_key(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        payload_b64, sig = token.split(".", 1)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Malformed token") from exc

    expected_sig = hmac.new(_get_signing_key(), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature")

    try:
        return json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid token payload") from exc


@app.post("/login")
def login(username: str, password: str):
    conn = get_db()
    # Fix CWE-89: Parameterized query prevents SQL injection.
    row = conn.execute(
        "SELECT id, username, role, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()

    if not row or not verify_password(password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(row["id"], row["username"], row["role"])
    # Fix CWE-200: Return only non-sensitive user metadata + signed token (never password_hash).
    # OAuth2 token_type value "bearer" is a public protocol constant, not a secret.
    return {
        "access_token": token,
        "token_type": "bearer",  # nosec B105
        "user": {"id": row["id"], "username": row["username"], "role": row["role"]},
    }


@app.get("/notes/{note_id}")
def read_note(note_id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db()
    row = conn.execute(
        "SELECT id, owner_id, title, content FROM notes WHERE id = ?",
        (note_id,),
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Note not found")

    # Fix CWE-639: Enforce ownership or admin role check.
    if row["owner_id"] != current_user["sub"] and current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: not authorized to access this note")

    return dict(row)


@app.get("/diagnostics/host")
def check_host(hostname: str, current_user: dict = Depends(get_current_user)):
    # Fix CWE-78: Validate hostname against strict allowlist and avoid shell=True.
    if not HOSTNAME_RE.match(hostname) or hostname.startswith("-"):
        raise HTTPException(status_code=400, detail="Invalid hostname format")

    ping_exe = "ping"
    args = [ping_exe, "-n", "1", hostname] if os.name == "nt" else [ping_exe, "-c", "1", hostname]
    result = subprocess.run(args, shell=False, capture_output=True, text=True, timeout=5)  # nosec B603
    return {"hostname": hostname, "returncode": result.returncode, "output": result.stdout}


@app.get("/files")
def read_shared_file(filename: str, current_user: dict = Depends(get_current_user)):
    # Fix CWE-22: Canonicalize path and enforce containment within FILES_DIR.
    if not filename or Path(filename).name != filename:
        raise HTTPException(status_code=400, detail="Invalid filename")

    candidate = (FILES_DIR / filename).resolve()
    try:
        candidate.relative_to(FILES_DIR)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Path traversal blocked") from exc

    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="File not found")

    return {"filename": filename, "content": candidate.read_text(encoding="utf-8")}


@app.post("/config/import")
def import_config(raw_yaml: str, current_user: dict = Depends(get_current_user)):
    # Fix CWE-502: Use yaml.safe_load to reject arbitrary Python object tags.
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=400, detail="Invalid or unsafe YAML payload") from exc

    if parsed is not None and not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Configuration root must be a key-value mapping")
    return {"imported": parsed or {}}


@app.get("/welcome", response_class=HTMLResponse)
def welcome_banner(name: str = "Guest"):
    # Fix CWE-79: Escape untrusted user input before HTML rendering.
    safe_name = html.escape(name, quote=True)
    return f"<html><body><h1>Welcome, {safe_name}!</h1></body></html>"
