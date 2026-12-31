"""Exercise Verify on the two versions of the certificate tests as untrusted patch text."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage0"))
from baseline import BIN, ROOT, check, digest, init_sample_repo

BASE = "e6fb6db48a58977004b854281ff48a10f32f38be"
FILE = "code-companion-rs/crates/cc-core/src/cleanroom.rs"
LABELS = ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"]


def run(root):
    earlier = subprocess.check_output(["git", "show", f"{BASE}:{FILE}"], cwd=ROOT, text=True)
    current = (ROOT / FILE).read_text()
    workspace = root / "sample"
    workspace.mkdir()
    init_sample_repo(workspace)
    target = workspace / "tests" / "sample.rs"
    target.parent.mkdir(exist_ok=True)
    results = {"release": digest(BIN), "source_base": BASE}
    for name, src, count in (("prior", earlier, 6), ("current", current, 0)):
        # Only use test fixture source as text. No Rust from the diff runs here.
        begin = src.index("fn is_public_cert_pem_accepts_only_pure_public_certificate_bundles")
        if name == "current":
            begin = src.index("fn synthetic_key(")
        end = src.index("let session = CleanRoomSession::prepare", src.index("let mixed_secret =", begin))
        target.write_text(src[begin:end])
        result = subprocess.run(
            [BIN, "verify", "--root", workspace, "--base", "HEAD", "--run-tests", "--format", "json"],
            cwd=workspace, env=dict(os.environ, CODE_COMPANION_CONFIG_DIR=str(root / "cfg")),
            capture_output=True, text=True, timeout=120,
        )
        report = json.loads(result.stdout)
        issues = [x for check_result in report["checks"] for x in check_result["findings"]
                  if x["rule"] == "leaked_secret_private_key_pem"]
        tests = [r["status"] for r in report["reruns"] if r["tool"] == "pytest"]
        check(tests == ["passed"], f"{name}: pytest did not run and pass")
        check(len(issues) == count and all(x["severity"] == "critical" for x in issues),
              f"{name}: wrong number or severity of findings")
        for label in LABELS:
            check(f"-----BEGIN {label}-----" not in result.stdout + result.stderr, "unredacted marker")
        check(result.returncode == int(count != 0) and report["passed"] == (count == 0),
              f"{name}: unexpected Verify result")
        results[name] = {"exit": result.returncode, "pytest": tests,
                         "critical_pem_lines": [x["line"] for x in issues],
                         "text_digest": digest(target)}
    return results


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(Path(tmp)), indent=2))
