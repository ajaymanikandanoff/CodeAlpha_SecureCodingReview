# Secure Coding Review & Remediation Report

**Intern Project:** CodeAlpha Cyber Security Internship — Task 3 (Secure Coding Review)  
**Target Language & Stack:** Python 3 / FastAPI + SQLite (`vulnerable_app/app.py`)  
**Audit Methods:** Automated Static Application Security Testing (**Bandit**) + Manual Line-by-Line Code Review (OWASP Top 10 / CWE)

---

## 1. Executive Summary

A security code review was conducted on the **Employee Notes & Diagnostics Portal** (`vulnerable_app/app.py`). The audit identified **7 security vulnerabilities** (2 Critical, 3 High, 2 Medium) spanning SQL injection, command injection, path traversal, weak cryptography, unsafe YAML deserialization, broken object-level authorization (IDOR), and reflected cross-site scripting (XSS).

Every finding was remediated in `secure_app/app.py`, verified with automated unit/security regression tests (`tests/test_security_fixes.py`), and re-scanned with **Bandit**, reducing static analysis findings to **0**.

---

## 2. Vulnerability Summary Matrix

| ID | Vulnerability | CWE | OWASP 2021 | Severity | Detection Method | Status |
|---|---|---|---|---|---|---|
| **F-01** | SQL Injection in `/login` and `/notes` | CWE-89 | A03: Injection | **Critical** | Bandit (B608) + Manual | Fixed |
| **F-02** | Hardcoded Secret & Unsalted MD5 Password Hash | CWE-798, CWE-328 | A02: Cryptographic Failures | **High** | Bandit (B105, B324) + Manual | Fixed |
| **F-03** | OS Command Injection in `/diagnostics/host` | CWE-78 | A03: Injection | **Critical** | Bandit (B602) + Manual | Fixed |
| **F-04** | Path Traversal in `/files` | CWE-22 | A01: Broken Access Control | **High** | Manual Review | Fixed |
| **F-05** | Unsafe YAML Deserialization in `/config/import` | CWE-502 | A08: Data Integrity Failures | **High** | Bandit (B506) + Manual | Fixed |
| **F-06** | Missing Auth / IDOR & Password Hash Exposure | CWE-639, CWE-200 | A01: Broken Access Control | **Medium** | Manual Review | Fixed |
| **F-07** | Reflected XSS in `/welcome` | CWE-79 | A03: Injection | **Medium** | Manual Review | Fixed |

---

## 3. Detailed Findings & Remediation Steps

### F-01: SQL Injection (CWE-89) — Critical
- **Location:** `vulnerable_app/app.py` (`login`, `read_note`)
- **Vulnerable Code:**
  ```python
  query = f"SELECT id, username, role, password_hash FROM users WHERE username = '{username}' AND password_hash = '{pw_hash}'"
  row = conn.execute(query).fetchone()
  ```
- **Risk:** Untrusted input is interpolated directly into SQL syntax, allowing attackers to bypass authentication or extract arbitrary rows.
- **Remediation:** Always use parameterized placeholders (`?`) so SQLite binds inputs as data, never executable SQL.
- **Fixed Code:**
  ```python
  row = conn.execute(
      "SELECT id, username, role, password_hash FROM users WHERE username = ?",
      (username,),
  ).fetchone()
  ```

### F-02: Hardcoded Secret & Weak MD5 Hashing (CWE-798, CWE-328) — High
- **Location:** `vulnerable_app/app.py` (`SECRET_KEY`, `hash_password_weak`)
- **Risk:** Hardcoded secrets leak through source control; unsalted MD5 is fast to crack via rainbow tables and brute-force GPUs.
- **Remediation:** Load secrets from environment variables (`PORTAL_SECRET_KEY`) and use a memory-hard, salted password KDF (`hashlib.scrypt` with 16-byte `secrets.token_bytes` salt and `hmac.compare_digest`).

### F-03: OS Command Injection (CWE-78) — Critical
- **Location:** `vulnerable_app/app.py` (`check_host`)
- **Vulnerable Code:**
  ```python
  cmd = f"ping -n 1 {hostname}" if os.name == "nt" else f"ping -c 1 {hostname}"
  result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
  ```
- **Risk:** Passing user input to `shell=True` lets shell metacharacters (`&&`, `;`, `|`) execute arbitrary OS commands.
- **Remediation:** Validate `hostname` against a strict regex allowlist (`^[a-zA-Z0-9.-]{1,253}$`, rejecting leading `-`) and pass an argument list with `shell=False`.

### F-04: Path Traversal (CWE-22) — High
- **Location:** `vulnerable_app/app.py` (`read_shared_file`)
- **Risk:** `os.path.join(FILES_DIR, filename)` allows `../` sequences or absolute paths to read files outside `shared_files/`.
- **Remediation:** Reject path separators (`Path(filename).name != filename`), call `.resolve()`, and verify `.relative_to(FILES_DIR)` before opening.

### F-05: Unsafe YAML Deserialization (CWE-502) — High
- **Location:** `vulnerable_app/app.py` (`import_config`)
- **Risk:** `yaml.load(..., Loader=yaml.Loader)` can instantiate arbitrary Python objects from YAML tags.
- **Remediation:** Replace with `yaml.safe_load(raw_yaml)` and validate the parsed structure type.

### F-06: Missing Authorization (IDOR) & Sensitive Data Exposure (CWE-639, CWE-200) — Medium
- **Location:** `vulnerable_app/app.py` (`login`, `read_note`)
- **Risk:** `login` returns `password_hash`; `read_note` has no authentication or owner verification, letting any user read any `note_id`.
- **Remediation:** Issue HMAC-SHA256 signed bearer tokens, enforce `Depends(get_current_user)`, check `row["owner_id"] == current_user["sub"]`, and omit `password_hash` from responses.

### F-07: Reflected Cross-Site Scripting (CWE-79) — Medium
- **Location:** `vulnerable_app/app.py` (`welcome_banner`)
- **Risk:** Unescaped `name` rendered inside `HTMLResponse` permits script injection in browsers.
- **Remediation:** Escape untrusted values with `html.escape(name, quote=True)`.

---

## 4. Secure Coding Best Practices Recommendations

1. **Shift Left with SAST in CI/CD:** Run `bandit` and dependency audits on every pull request.
2. **Enforce Least Privilege & Fail Closed:** Require authentication and object-level ownership checks by default.
3. **Never Roll Custom Crypto or Weak Hashes:** Use `scrypt`/`Argon2id` for passwords and `secrets` for tokens.
4. **Treat All External Input as Untrusted:** Parameterize SQL, avoid `shell=True`, canonicalize file paths, and escape HTML outputs.
