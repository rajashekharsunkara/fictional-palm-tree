"""Pause a disposable MCP server just before a trial mutation, then write independently."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage1"))
import exercise as lab

OTHER = "later independent edit\n"
ROUTES = ("write", "undo", "restart")


def journal(t):
    path = t.work / ".code-companion/undo_journal.json"
    return json.loads(path.read_text())["records"] if path.exists() else []


def compete(t, scenario, desired):
    if scenario == "in_place":
        t.file.write_text(OTHER)
    elif scenario in ("replace", "same_result"):
        replacement = t.base / "other.txt"
        replacement.write_text(desired if scenario == "same_result" else OTHER)
        replacement.replace(t.file)
    else:
        raise ValueError(scenario)


def run(route, scenario, site):
    t = lab.Trial()
    with ExitStack() as stack:
        stack.callback(t.doCleanups)
        t.setUp()
        t.create()
        t.env["TRIAL_PROBE"] = str(t.base)
        t.env["TRIAL_BOUNDARY"] = site
        write = dict(lab.ARGS, content=lab.AFTER)
        if route == "restart":
            with t.client() as initial:
                t.assertFalse(initial.call_tool("write_file", write)[1])
        client = stack.enter_context(t.client())
        if route == "undo":
            t.assertFalse(client.call_tool("write_file", write)[1])
        t.assertEqual(t.file.read_text(), lab.BEFORE if route == "write" else lab.AFTER)
        old_journal = journal(t)
        tool = "write_file" if route == "write" else "undo_last_edit"
        args = write if route == "write" else lab.ARGS
        if scenario == "open":
            writer = stack.enter_context(t.file.open("r+b", buffering=0))
        (t.base / "armed").touch()
        client._send({"jsonrpc": "2.0", "id": 91, "method": "tools/call",
                      "params": {"name": tool, "arguments": args}})
        entered = t.base / "entered"
        deadline = time.monotonic() + 10
        while not entered.exists() or not entered.stat().st_size:
            if time.monotonic() >= deadline or client._proc.poll() is not None or not client._lines.empty():
                raise RuntimeError(f"{route} never reached {site}")
            time.sleep(.002)
        try:
            t.assertEqual(entered.read_text(), route if site == "before" else site)
            if site == "publish":
                t.assertFalse(t.file.exists())
            if scenario == "kill":
                client._proc.kill()
                t.assertEqual(client._proc.wait(timeout=5), -9)
                t.assertIsNone(client._lines.get(timeout=5))
                t.assertFalse(t.file.exists())
                t.assertEqual(journal(t), old_journal)
                report = t.status()
                t.assertEqual(report["history"], "incomplete")
                t.assertEqual(report["interrupted"], 1)
                t.assertIsNone(report["operations"][-1]["outcome"])
                t.assertEqual(t.output.read_text(), lab.BEFORE)
                t.assertEqual((t.folder / "original").read_text(), lab.BEFORE)
                reset = Path(t.cli("reset", t.id)["directory"])
                t.assertEqual((reset / "work" / lab.NAME).read_text(), lab.BEFORE)
                t.assertFalse(t.file.exists())
                stored = [p.read_text() for p in (t.folder / "versions").iterdir()]
                t.assertIn(lab.BEFORE, stored)
                t.assertIn(lab.AFTER, stored)
                return dict(route=route, scenario=scenario, site=site, owner_intact=True,
                            journal_unchanged=True, both_versions_preserved=True,
                            history=report["history"], independent_reset=True)
            if scenario == "open":
                writer.write(OTHER.encode())
                writer.truncate()
                writer.close()
            else:
                desired = lab.AFTER if route == "write" else lab.BEFORE
                compete(t, scenario, desired)
                independent = desired if scenario == "same_result" else OTHER
                t.assertEqual(t.file.read_text(), independent)
                # Keep the inode alive so unlink + reuse cannot pass this check.
                competing = stack.enter_context(t.file.open("rb"))
        finally:
            (t.base / "resume").touch()
        reply = json.loads(client._lines.get(timeout=20))
        t.assertEqual(reply["id"], 91)
        client.close()
        t.assertEqual(t.output.read_text(), lab.BEFORE)
        t.assertEqual((t.folder / "original").read_text(), lab.BEFORE)
        report = t.status()
        op = report["operations"][-1]
        t.assertEqual(op["tool"], tool)
        row = json.loads(t.ledger.read_text().splitlines()[-1])
        t.assertEqual(row["entry_hash"], op["outcome"]["ledger_hash"])
        t.assertEqual(row["status"], op["outcome"]["status"])
        now = t.file.read_text()
        t.assertEqual(op["outcome"]["after"], lab.digest(t.file))
        saved = [p.read_text() for p in (t.folder / "versions").glob("*")]
        if scenario == "open":
            t.assertEqual(now, lab.AFTER if route == "write" else lab.BEFORE)
            t.assertEqual(row["files_written"][0]["after_sha256"], lab.digest(t.file))
        if site == "publish" and scenario != "open":
            t.assertIn(lab.BEFORE if route == "write" else lab.AFTER, saved)
        preserved = OTHER in saved if scenario == "open" else (
            now == independent and t.file.stat().st_ino == os.fstat(competing.fileno()).st_ino)
        return dict(route=route, scenario=scenario, site=site, owner_intact=True,
                    competing_edit_preserved=preserved, journal_unchanged=old_journal == journal(t),
                    error=reply["result"].get("isError", False), ledger=row["status"],
                    recorded_writes=len(row["files_written"]), history=report["history"],
                    final={lab.BEFORE:"baseline", lab.AFTER:"proposal", OTHER:"independent"}[now])


if __name__ == "__main__":
    scenarios = ["in_place", "replace"]
    if sys.argv[1] in ("detach", "publish"):
        scenarios.append("same_result")
    if sys.argv[1] == "publish":
        scenarios += ["open", "kill"]
    rows = [run(route, scenario, sys.argv[1]) for route in ROUTES for scenario in scenarios]
    print(json.dumps({"binary": lab.digest(lab.BINARY), "cases": rows}, indent=2), flush=True)
    failures = [r for r in rows if r["scenario"] != "kill" and not (r["competing_edit_preserved"] and r["journal_unchanged"]
                and r["error"] and r["ledger"] != "allowed" and r["recorded_writes"] == int(r["scenario"] == "open")
                and r["history"] == "incomplete")]
    if failures:
        raise AssertionError(f"{len(failures)} unsafe outcomes")
