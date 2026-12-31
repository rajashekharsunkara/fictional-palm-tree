"""Combine four lab submissions in a fresh private copy. No checkout writes."""

import subprocess
import sys
from pathlib import Path

evaluation = Path(__file__).resolve().parents[1]
agents = evaluation / "stage1_parallel"
r51 = evaluation / "unfinished_recovery"
lab = Path(
    subprocess.check_output([sys.executable, "-B", r51 / "stage.py"], text=True).strip()
)
work = lab / "code-companion-rs"
print(lab, flush=True)


def apply(patch, depth=1):
    subprocess.run(
        ["git", "apply", "--whitespace=error", f"-p{depth}", "-"],
        input=patch,
        cwd=work,
        check=True,
    )


apply((r51 / "recovery.patch").read_bytes())
writer = (agents / "writers/evidence/candidate.patch").read_bytes()
subprocess.run(
    ["git", "apply", "--check", "--whitespace=error", "-"],
    input=writer,
    cwd=work,
    check=True,
)
apply((agents / "attribution/candidate.patch").read_bytes())
apply((agents / "confirmation/candidate.patch").read_bytes(), 2)
apply((agents / "acceptance/candidate.patch").read_bytes())
raw = subprocess.run(
    ["git", "apply", "--check", "--whitespace=error", "-"],
    input=writer,
    cwd=work,
    capture_output=True,
)
print("raw writer patch exit", raw.returncode, raw.stderr.decode(), file=sys.stderr)
if not raw.returncode or b"server.rs:673" not in raw.stderr:
    raise RuntimeError("unexpected patch state, review before combining")
# Include the two existing attribution fields as context for the two writer additions.
for old, new in [
    (b"@@ -673,6 +673,7 @@", b"@@ -673,8 +673,9 @@"),
    (b"@@ -694,6 +695,7 @@", b"@@ -694,8 +695,9 @@"),
    (
        b"+    pub(crate) observed_task_id: Option<String>,",
        b"     pub(crate) reservation_op_id: Option<String>,\n     pub(crate) task_revision: Option<u64>,\n+    pub(crate) observed_task_id: Option<String>,",
    ),
    (
        b"+            observed_task_id: None,",
        b"             reservation_op_id: None,\n             task_revision: None,\n+            observed_task_id: None,",
    ),
]:
    if writer.count(old) != 1:
        raise ValueError("writer patch changed")
    writer = writer.replace(old, new)
apply(writer)
