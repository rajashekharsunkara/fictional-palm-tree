"""Review original checksums and rerun two reporting tools without changing submitted files."""

import contextlib
import hashlib
import json
from pathlib import Path
import io
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[1]
agents = here.parent / "stage1_parallel"


def check(path, cwd):
    bad = []
    rows = path.read_text().splitlines()
    for line in rows:
        digest, name = line.split(maxsplit=1)
        target = cwd / name
        if (
            not target.is_file()
            or hashlib.sha256(target.read_bytes()).hexdigest() != digest
        ):
            bad.append(name)
    return {"count": len(rows), "bad": bad}


result = {}
for d in sorted(agents.iterdir()):
    if not (d / "SHA256SUMS").is_file():
        continue
    manifest = next(
        f
        for f in [d / "evidence/inputs.sha256", d / "evidence/sources.sha256"]
        if f.is_file()
    )
    result[d.name] = {
        "inputs": check(manifest, root),
        "submission": check(d / "SHA256SUMS", d),
    }
    log = (
        d
        / "evidence"
        / (
            "workspace-test.txt"
            if d.name == "confirmation"
            else "rust-workspace-check.txt"
        )
    )
    import re

    groups = re.findall(
        r"(\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out",
        log.read_text(),
    )
    result[d.name]["rust_groups"] = len(groups)
    result[d.name]["reported_rust_totals"] = [
        sum(map(int, column)) for column in zip(*groups)
    ]
a = agents / "acceptance"
result["requirements"] = check(a / "requirements.sha256", a)
with tempfile.TemporaryDirectory() as tmp:
    scratch = Path(tmp)
    # Redirect only the audit's write. Keep all input paths and checks unchanged.
    script = a / "audit_prior_claims.py"
    code = script.read_text()
    old = 'out_path = HERE / "evidence/prior_claims_audit.json"'
    if code.count(old) != 1:
        raise ValueError("review audit output path")
    code = code.replace(old, 'out_path = scratch / "audit.json"')
    ns = {"__file__": str(script), "__name__": "review", "scratch": scratch}
    exec(compile(code, str(script), "exec"), ns)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = ns["main"]()
    report = (scratch / "audit.json").read_bytes()
    result["acceptance"]["recomputed_audit"] = {
        "exit": rc,
        "sha256": hashlib.sha256(report).hexdigest(),
        "matches_current_file": report
        == (a / "evidence/prior_claims_audit.json").read_bytes(),
    }
    c = agents / "confirmation"
    for n in (1, 4):
        obs = c / f"evidence/observer-candidate-{n}.json"
        actors = c / f"evidence/actors-candidate-{n}.json"
        mat = json.loads(actors.read_text())

        def score(path):
            p = subprocess.run(
                [sys.executable, "-B", c / "human_score.py", obs, path],
                capture_output=True,
                text=True,
            )
            return {
                "exit": p.returncode,
                "asserts_injection": "inject reviewer terminal input" in p.stderr,
                "fields": json.loads(p.stdout),
            }

        record = {"original": score(actors)}
        # A synthetic internal-consistency check, never evidence of human input.
        same = mat["actors"]["same_account_process"]
        script_actor = mat["actors"]["scripted_reviewer"]
        for flag in (
            "can_inject_tmux_input",
            "injected_action_observed",
            "can_write_enrollment",
            "can_write_observer",
            "can_submit",
        ):
            same[flag] = False
        script_actor.update(can_submit=False, submitted_status="unavailable")
        edited = scratch / "synthetic.json"
        edited.write_text(json.dumps(mat))
        record["synthetic_no_injection"] = score(edited)
        result["confirmation"][f"reporting_control_{n}"] = record
print(json.dumps(result, indent=2))
if (
    any(
        v.get("submission", {}).get("bad") or v.get("inputs", {}).get("bad")
        for v in result.values()
    )
    or result["requirements"]["bad"]
    or result["confirmation"]["reporting_control_1"]["synthetic_no_injection"][
        "asserts_injection"
    ]
):
    sys.exit(1)
