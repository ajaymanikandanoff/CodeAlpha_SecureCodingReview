"""
VULNERABLE SAMPLE APPLICATION (For Educational Security Audit Only)
--------------------------------------------------------------------
Target: Python / FastAPI Employee Notes & Diagnostics Portal
Purpose: Intentionally contains common OWASP Top 10 / CWE vulnerabilities
         for static analysis (Bandit) and manual secure coding review.
DO NOT deploy this version to any network or production environment.
"""

import hashlib
import os
import sqlite3
import subprocess
from pathlib import Path

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="Employee Portal (Pre-Audit / Vulnerable)")

# FINDING-02 (CWE-798): Hardcoded cryptographic secret
SECRET_KEY = "super-secret-dev-key-do-not-use"

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "portal_vuln.db"
FILES_DIR = BASE_DIR / "shared_files"


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    FILES_DIR.mkdir(exist_ok=True)
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, content TEXT)"
    )
    conn.commit()
    conn.close()


# FINDING-02b (CWE-328): Unsalted MD5 for password hashing
def hash_password_weak(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


@app.post("/login")
def login(username: str, password: str):
    pw_hash = hash_password_weak(password)
    conn = get_db()
    # FINDING-01 (CWE-89): SQL Injection via f-string concatenation
    query = f"SELECT id, username, role, password_hash FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    row = conn.execute(query).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    # FINDING-06a (CWE-200): Sensitive password_hash exposed in API response
    return dict(row)


@app.get("/notes/{note_id}")
def read_note(note_id: int):
    conn = get_db()
    # FINDING-06b (CWE-639): Missing authentication & ownership check (IDOR)
    row = conn.execute(f"SELECT id, owner_id, title, content FROM notes WHERE id = {note_id}").fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Note not found")
    return dict(row)


@app.get("/diagnostics/host")
def check_host(hostname: str):
    # FINDING-03 (CWE-78): OS Command Injection via shell=True and untrusted input
    cmd = f"ping -n 1 {hostname}" if os.name == "nt" else f"ping -c 1 {hostname}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
    return {"output": result.stdout, "errors": result.stderr}


@app.get("/files")
def read_shared_file(filename: str):
    # FINDING-04 (CWE-22): Path Traversal via unvalidated path join
    target = os.path.join(str(FILES_DIR), filename)
    with open(target, "r", encoding="utf-8") as fh:
        return {"filename": filename, "content": fh.read()}


@app.post("/config/import")
def import_config(raw_yaml: str):
    # FINDING-05 (CWE-502): Unsafe YAML deserialization using FullLoader / Loader
    parsed = yaml.load(raw_yaml, Loader=yaml.Loader)
    return {"imported": parsed}


@app.get("/welcome", response_class=HTMLResponse)
def welcome_banner(name: str = "Guest"):
    # FINDING-07 (CWE-79): Reflected XSS via unescaped HTML interpolation
    return f"<html><body><h1>Welcome, {name}!</h1></body></html>"
