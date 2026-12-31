"""Never persist certificates, responses, prompts or input. No personal device needed."""

import json
from pathlib import Path
import subprocess
import tempfile

from checks import APP, fixture, rejection, require
import verifier as v

here = Path(__file__).resolve().parent
code = b"2" * 32
packet, pin, synthetic = fixture(code)
require(v.validate(packet, synthetic, APP, code, pin) == "preserve", "local control")
roots, revoked = v.google()
failure = rejection(lambda: v.validate(packet, (roots, revoked), APP, code, pin))
require(failure == "untrusted-chain", "synthetic issuer trusted")
result = dict(
    google_roots=len(roots),
    status_entries=len(revoked),
    synthetic_issuer_control="fixture-only",
    google_trust=failure,
)
for name, answer in [("cancel", "\n"), ("missing_input", "")]:
    proc = subprocess.run(
        ["bash", here / "review.sh"],
        input=answer,
        text=True,
        capture_output=True,
        timeout=30,
    )
    require(
        proc.returncode == 1
        and "Enter the public key fingerprint" in proc.stdout
        and "No verified response" in proc.stderr
        and "Protected response verified" not in proc.stdout,
        name,
    )
    result[name] = "refused"
with tempfile.TemporaryDirectory() as base:
    response = Path(base) / "synthetic.json"
    response.write_bytes(packet)
    proc = subprocess.run(
        ["bash", here / "review.sh"],
        input=f"{pin.hex()}\n{response}\n",
        text=True,
        capture_output=True,
        timeout=40,
    )
    require(
        proc.returncode == 1
        and "enter the private response" in proc.stdout
        and "No verified response" in proc.stderr
        and "Protected response verified" not in proc.stdout,
        "untrusted file",
    )
    result["launcher_synthetic_file"] = "refused"
print(json.dumps(dict(result, owner_proven=False, authority_granted=False), indent=2))
