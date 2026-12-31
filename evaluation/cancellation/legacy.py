"""Read real Round 32 histories. Never backfill missing cancellation observations."""
import json
from pathlib import Path
import subprocess

from windows import Link, lab


def check(t, trial):
    t.setUp()
    old = Path(__file__).resolve().parents[2] / "code-companion-rs/target/round32/code-companion"
    t.assertEqual(lab.digest(old), "d304bed2306afa0b8a37a1cbbf15d8a49558fbb469b636078d72a0af8d5c5f98")
    t.start()
    t.env["TRIAL_BIN"] = str(old)
    x = t.trial
    connect = x.client if trial else t.ordinary
    args = lab.ARGS if trial else {"file_path": "build/" + lab.NAME}
    with connect() as c:
        t.assertFalse(c.call_tool("view_file", args)[1])
    t.env["TRIAL_BIN"] = str(lab.BINARY)
    status = x.status if trial else t.status

    def ops():
        return status()["operations"] if trial else [call["operation"] for call in status()["calls"]]

    previous, = ops()
    t.assertNotIn("cancellation_observed", previous["outcome"])
    with connect() as c:
        t.assertFalse(c.call_tool("view_file", args)[1])
    prior, current = ops()
    t.assertEqual(previous, prior)
    t.assertNotEqual(current["session"], previous["session"])
    before = t.record.read_bytes()
    result = subprocess.run([lab.BINARY, "task", "link", t.id, "--root", t.project, "--trial", x.id,
                             "--revision", "1", "--trial-revision", "1"],
                            env=t.env, cwd=t.base, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    if result.returncode:
        t.assertIn(b"incomplete" if trial else b"history", result.stderr)
        t.assertEqual(before, t.record.read_bytes())
    t.assertEqual(t.target.read_text(), lab.BEFORE)
    return dict(trial=trial, prior_preserved=True, linked=result.returncode == 0,
                new_cancelled=current["outcome"].get("cancellation_observed"))


if __name__ == "__main__":
    rows = []
    for mode in (False, True):
        fixture = Link()
        try:
            rows.append(check(fixture, mode))
        finally:
            fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "legacy": rows}, indent=2), flush=True)
    if any(r["linked"] or r["new_cancelled"] is not False for r in rows):
        raise AssertionError("Missing evidence treated as current")
