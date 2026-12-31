"""Run the unmodified 29-case evaluation/concurrent_workspace suite against the Round 40 candidate.

Verifies the concrete behavioral trade-off of active-writer refusal:
- Cooperating-client, stale-history, and queued-checkpoint cases (`clients.py`, 11/11) pass.
- Both `races.py` groups (`release` 12 cases, `probe` 6 cases) fail setup because `races.py:103`
  opens an idle writable `r+b` handle before sending MCP requests, which active-writer refusal
  blocks up front.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CONCURRENT = HERE.parent / "concurrent_workspace"
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import digest as file_digest


def run_group(binary, script, kind):
    proc = subprocess.run(
        [sys.executable, "-B", str(CONCURRENT / f"{script}.py"), kind],
        env=dict(os.environ, STAGE1_BIN=str(binary)),
        capture_output=True,
        text=True,
    )
    info = {
        "group": f"{script}-{kind}",
        "returncode": proc.returncode,
    }
    if script == "clients":
        if proc.returncode != 0:
            raise AssertionError(f"{script} {kind} failed unexpectedly:\n{proc.stderr[-800:]}")
        report = json.loads(proc.stdout)
        rows = report["cases"]
        expected = 8 if kind == "release" else 3
        if len(rows) != expected or not all(r["safe"] for r in rows):
            raise AssertionError(f"unexpected clients result: {rows}")
        info.update(passed=len(rows), total=expected, outcome="passed")
    else:
        if proc.returncode == 0:
            raise AssertionError(f"{script} {kind} unexpectedly succeeded under active-writer refusal")
        stderr_tail = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else ""
        if kind == "release":
            if "AssertionError:" not in proc.stderr or "'owner text\\n' != 'proposal\\n'" not in proc.stderr:
                raise AssertionError(f"unexpected races release stderr:\n{proc.stderr[-800:]}")
            reason = "setup blocked: races.py holds an idle r+b handle open before sending edit"
        else:
            if "AssertionError: missing event" not in proc.stderr:
                raise AssertionError(f"unexpected races probe stderr:\n{proc.stderr[-800:]}")
            reason = "setup blocked: lease refused idle r+b handle before reaching pre-move pause"
        info.update(
            passed=0,
            total=12 if kind == "release" else 6,
            outcome="blocked_by_idle_open_writer",
            reason=reason,
            stderr_last_line=stderr_tail,
        )
    return info


def main():
    binary = Path(os.environ["STAGE1_BIN"]).resolve()
    groups = [
        run_group(binary, "clients", "release"),
        run_group(binary, "clients", "probe"),
        run_group(binary, "races", "release"),
        run_group(binary, "races", "probe"),
    ]
    passed = sum(g["passed"] for g in groups)
    total = sum(g["total"] for g in groups)
    print(json.dumps({
        "binary": file_digest(binary),
        "unmodified_concurrent_workspace_passed": passed,
        "unmodified_concurrent_workspace_total": total,
        "groups": groups,
    }, indent=2))


if __name__ == "__main__":
    main()
