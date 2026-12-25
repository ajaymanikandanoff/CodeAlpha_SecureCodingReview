# CodeAlpha — Task 3: Secure Coding Review

A complete **Python Secure Coding Review & Remediation Project** built for the **CodeAlpha Cyber Security Internship (Task 3)**.

This repository demonstrates how to audit an application using **static analysis (`Bandit`)** and **manual OWASP/CWE code review**, document findings with remediation guidance, and verify the hardened implementation using automated security tests.

---

## Project Structure

```text
CodeAlpha_SecureCodingReview/
├── vulnerable_app/
│   └── app.py                  # Pre-audit FastAPI + SQLite app (7 intentional CWEs)
├── secure_app/
│   └── app.py                  # Post-audit remediated application (0 Bandit issues)
├── scripts/
│   └── run_audit.py            # Runs Bandit on vulnerable_app/ vs secure_app/
├── reports/
│   ├── bandit_vulnerable.txt   # Static analysis output before remediation
│   └── bandit_secure.txt       # Static analysis output after remediation
├── tests/
│   └── test_security_fixes.py  # Pytest security regression suite
├── AUDIT_REPORT.md             # Full audit report, CWE mappings & remediation steps
├── requirements.txt
└── README.md
```

---

## Audited Vulnerabilities & Fixes

1. **SQL Injection (`CWE-89`)** → Replaced string formatting with parameterized SQLite queries (`?`).
2. **Hardcoded Secret & Weak MD5 Hash (`CWE-798`, `CWE-328`)** → Moved secrets to environment variables and upgraded to salted `hashlib.scrypt` + `hmac.compare_digest`.
3. **OS Command Injection (`CWE-78`)** → Removed `shell=True` and added strict regex allowlist validation.
4. **Path Traversal (`CWE-22`)** → Canonicalized file paths with `Path.resolve()` and enforced directory containment.
5. **Unsafe Deserialization (`CWE-502`)** → Replaced `yaml.load(..., Loader=yaml.Loader)` with `yaml.safe_load()`.
6. **Broken Access Control / IDOR & Data Exposure (`CWE-639`, `CWE-200`)** → Added signed bearer token authentication, ownership verification, and stripped password hashes from responses.
7. **Reflected XSS (`CWE-79`)** → Applied `html.escape()` on rendered HTML parameters.

---

## How to Run

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Static Analysis Audit (Before & After)
```bash
python scripts/run_audit.py
```

### 3. Run Security Verification Tests
```bash
pytest -v
```

### 4. Read Full Documentation
See [AUDIT_REPORT.md](AUDIT_REPORT.md) for detailed findings, risk analysis, and secure coding recommendations.
