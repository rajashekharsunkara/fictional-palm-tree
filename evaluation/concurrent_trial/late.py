"""Real stdio trials, no instrumentation. Write through an old handle after the response."""
import json
from pathlib import Path
import subprocess
import sys
import os

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "task_link"))
from links import Link, lab
from races import OTHER, ROUTES, journal


def exercise(link, route, change):
    link.setUp()
    link.start()
    t = link.trial
    link.link()
    write = dict(lab.ARGS, content=lab.AFTER)
    if route == "restart":
        with t.client() as first:
            t.assertFalse(first.call_tool("write_file", write)[1])
    with t.client() as client:
        if route == "undo":
            t.assertFalse(client.call_tool("write_file", write)[1])
        with t.file.open("r+b", buffering=0) as writer:
            if route == "write":
                t.assertFalse(client.call_tool("write_file", write)[1])
                installed = lab.AFTER
            else:
                t.assertFalse(client.call_tool("undo_last_edit", lab.ARGS)[1])
                installed = lab.BEFORE
            t.assertEqual(t.file.read_text(), installed)
            records = journal(t)
            retained = t.folder / "versions"
            entries = (t.folder / "versions.log").read_text().splitlines()
            t.assertEqual(len(entries), 1 if route == "write" else 2)
            saved = retained / entries[-1]
            t.assertEqual(saved.stat().st_ino, os.fstat(writer.fileno()).st_ino)
            if change == "missing":
                saved.unlink()
            else:
                writer.write(OTHER.encode())
                writer.truncate()
                t.assertEqual(saved.read_text(), OTHER)
        tool, args = ("undo_last_edit", lab.ARGS) if route == "write" else ("write_file", write)
        _, refused = client.call_tool(tool, args)
    state = t.status()
    linked = link.status()["link"]["state"]
    reopen = subprocess.run([lab.BINARY, "trial", "serve", t.id], cwd=t.base, env=t.env,
                            stdin=subprocess.DEVNULL, timeout=15, capture_output=True)
    fresh = Path(t.cli("reset", t.id)["directory"])
    t.assertEqual((fresh / "work" / lab.NAME).read_text(), lab.BEFORE)
    t.assertEqual(t.output.read_text(), lab.BEFORE)
    t.assertEqual((t.folder / "original").read_text(), lab.BEFORE)
    t.assertNotIn(OTHER.strip(), json.dumps(state) + t.ledger.read_text())
    return dict(route=route, change=change, refused=refused, history=state["history"], link=linked,
                journal_unchanged=journal(t) == records, selected_preserved=t.file.read_text() == installed,
                reopen_refused=reopen.returncode != 0 and b"versions" in reopen.stderr,
                original_intact=True, reset=True)


if __name__ == "__main__":
    rows = []
    for route in ROUTES:
        for change in ("late", "missing"):
            fixture = Link()
            try:
                rows.append(exercise(fixture, route, change))
            finally:
                fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "cases": rows}, indent=2), flush=True)
    failures = [r for r in rows if not (r["refused"] and r["history"] == "incomplete"
                and r["link"] == "unresolved" and r["journal_unchanged"]
                and r["selected_preserved"] and r["reopen_refused"])]
    if failures:
        raise AssertionError(f"{len(failures)} unsafe recoveries")
