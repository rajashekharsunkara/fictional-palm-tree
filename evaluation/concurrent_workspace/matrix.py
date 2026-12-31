"""Run every schedule and preserve failures. The current matrix exits nonzero on any loss."""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "code-companion-rs"
folder = Path(sys.argv[1]).resolve()
mode = sys.argv[2]
server = {"prior": "round34", "current": "release"}[mode]
results = []
errors = []
for source in ["clients", "races"]:
    for kind in ["release", "probe"]:
        executable = folder / mode if kind == "probe" else ROOT / "target" / server / "code-companion"
        proc = subprocess.run([sys.executable, "-B", HERE / f"{source}.py", kind], text=True,
                              capture_output=True, env=dict(os.environ, STAGE1_BIN=str(executable)))
        name = f"{mode}-{source}-{kind}"
        (folder / f"{name}.json").write_text(proc.stdout)
        (folder / f"{name}.err").write_text(proc.stderr)
        try:
            report = json.loads(proc.stdout)
            rows = report["cases"]
            expected = {"clients": {"probe": 3, "release": 8}, "races": {"probe": 6, "release": 12}}
            if len(rows) != expected[source][kind]:
                raise ValueError("missing cases")
            if source == "clients":
                failed = sum(not r["safe"] for r in rows)
            else:
                failed = sum(not (r["preserved"] and r["survives_recovery"]
                             and (kind == "release" or (r["refused"] and r["journal_unchanged"]
                                                       and not r["receipts"]))) for r in rows)
            if proc.returncode != int(failed > 0) or (failed and
                    f"AssertionError: {failed} unsafe " not in proc.stderr):
                raise ValueError("unexpected result")
            results.append(dict(name=name, passed=len(rows)-failed, failed=failed,
                                binary=report["binary"], returncode=proc.returncode))
        except (KeyError, ValueError) as error:
            errors.append(dict(name=name, error=str(error), stderr=proc.stderr[-600:]))

print(json.dumps(dict(results=results, errors=errors), indent=2), flush=True)
if errors or any(r["failed"] for r in results):
    raise SystemExit(1)
