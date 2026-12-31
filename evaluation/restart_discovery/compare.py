"""Run the unchanged 4-group direct-visibility comparison on Round 38 builds; keep red exit."""
import json
from pathlib import Path
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
folder = Path(sys.argv[1]).resolve()
results = []
for source in ("clients", "races"):
    for kind in ("release", "probe"):
        name = f"{source}-{kind}"
        exe = folder / ("plain" if kind == "release" else "probe")
        proc = subprocess.run(
            [sys.executable, "-B", HERE.parent / "concurrent_workspace" / f"{source}.py", kind],
            env=dict(os.environ, STAGE1_BIN=str(exe)),
            capture_output=True,
            text=True,
        )
        (folder / f"{name}.json").write_text(proc.stdout)
        (folder / f"{name}.err").write_text(proc.stderr)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        results.append({"group": name, "exit": proc.returncode})
print(json.dumps(results, indent=2))
if any(row["exit"] for row in results):
    raise SystemExit(1)
