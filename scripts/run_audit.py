"""
Automated Static Security Audit Runner
--------------------------------------
Runs Bandit static analysis against both `vulnerable_app/` and `secure_app/`,
saves the text reports to `reports/`, and prints a comparison summary.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"


def run_bandit(target_dir: Path, output_file: Path) -> int:
    cmd = [sys.executable, "-m", "bandit", "-r", str(target_dir), "-f", "txt"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(proc.stdout + ("\n" + proc.stderr if proc.stderr else ""), encoding="utf-8")
    return proc.returncode


def main() -> int:
    vuln_report = REPORTS_DIR / "bandit_vulnerable.txt"
    sec_report = REPORTS_DIR / "bandit_secure.txt"

    vuln_rc = run_bandit(ROOT / "vulnerable_app", vuln_report)
    sec_rc = run_bandit(ROOT / "secure_app", sec_report)

    print(f"[*] Bandit scan on vulnerable_app/ exited with code {vuln_rc} -> {vuln_report}")
    print(f"[*] Bandit scan on secure_app/     exited with code {sec_rc} -> {sec_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
