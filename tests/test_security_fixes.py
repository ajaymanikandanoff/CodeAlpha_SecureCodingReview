import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from secure_app import app as secure_module  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_portal.db"
    files_dir = tmp_path / "shared_files"
    files_dir.mkdir()
    (files_dir / "policy.txt").write_text("Company Security Policy v1.0", encoding="utf-8")
    secret_outside = tmp_path / "secret.txt"
    secret_outside.write_text("TOP_SECRET_DO_NOT_EXPOSE", encoding="utf-8")

    monkeypatch.setattr(secure_module, "DB_PATH", db_file)
    monkeypatch.setattr(secure_module, "FILES_DIR", files_dir.resolve())
    monkeypatch.setenv("PORTAL_SECRET_KEY", "test-only-random-secret-9f8e7d6c")

    secure_module.init_db()
    conn = secure_module.get_db()
    conn.execute(
        "INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
        (1, "alice", secure_module.hash_password("AliceStrongPass!23"), "user"),
    )
    conn.execute(
        "INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
        (2, "bob", secure_module.hash_password("BobStrongPass!23"), "user"),
    )
    conn.execute(
        "INSERT INTO notes (id, owner_id, title, content) VALUES (?, ?, ?, ?)",
        (10, 1, "Alice Note", "Quarterly security checklist"),
    )
    conn.execute(
        "INSERT INTO notes (id, owner_id, title, content) VALUES (?, ?, ?, ?)",
        (20, 2, "Bob Private Note", "Bob confidential salary review"),
    )
    conn.commit()
    conn.close()

    return TestClient(secure_module.app)


def _auth_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/login", params={"username": username, "password": password})
    assert resp.status_code == 200
    data = resp.json()
    assert "password_hash" not in data["user"]
    return {"Authorization": f"Bearer {data['access_token']}"}


def test_login_blocks_sqli_and_hides_password_hash(client: TestClient):
    ok = client.post("/login", params={"username": "alice", "password": "AliceStrongPass!23"})
    assert ok.status_code == 200
    assert "password_hash" not in ok.json()["user"]

    sqli = client.post("/login", params={"username": "' OR '1'='1", "password": "wrong"})
    assert sqli.status_code == 401


def test_idor_blocked_for_other_users_notes(client: TestClient):
    headers = _auth_headers(client, "alice", "AliceStrongPass!23")

    own_note = client.get("/notes/10", headers=headers)
    assert own_note.status_code == 200
    assert own_note.json()["title"] == "Alice Note"

    other_note = client.get("/notes/20", headers=headers)
    assert other_note.status_code == 403

    unauth = client.get("/notes/10")
    assert unauth.status_code == 401


def test_path_traversal_blocked(client: TestClient):
    headers = _auth_headers(client, "alice", "AliceStrongPass!23")

    valid = client.get("/files", params={"filename": "policy.txt"}, headers=headers)
    assert valid.status_code == 200
    assert "Company Security Policy" in valid.json()["content"]

    traversal = client.get("/files", params={"filename": "../secret.txt"}, headers=headers)
    assert traversal.status_code == 400


def test_command_injection_input_rejected(client: TestClient):
    headers = _auth_headers(client, "alice", "AliceStrongPass!23")
    bad = client.get("/diagnostics/host", params={"hostname": "127.0.0.1 && whoami"}, headers=headers)
    assert bad.status_code == 400


def test_safe_yaml_blocks_python_object_tags(client: TestClient):
    headers = _auth_headers(client, "alice", "AliceStrongPass!23")

    valid = client.post("/config/import", params={"raw_yaml": "timeout: 30\nmode: strict"}, headers=headers)
    assert valid.status_code == 200
    assert valid.json()["imported"]["mode"] == "strict"

    unsafe_tag = "!!python/object/apply:os.getcwd []"
    blocked = client.post("/config/import", params={"raw_yaml": unsafe_tag}, headers=headers)
    assert blocked.status_code == 400


def test_welcome_escapes_html_xss(client: TestClient):
    resp = client.get("/welcome", params={"name": "<script>alert(1)</script>"})
    assert resp.status_code == 200
    assert "<script>" not in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text


def test_bandit_reports_zero_issues_on_secure_app():
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-r", str(ROOT / "secure_app"), "-q"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
