"""Kill a disposable server after recording a mutation and before sending its reply."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cancellation"))
from windows import lab, logs, records, until

KEY = "code-companion/operation"
OTHER = "newer proposal\n"


def create(t, guarded=True):
    if guarded:
        cli = t.cli

        def allocate(action, *args, **kwargs):
            t.assertEqual(action, "create")
            return cli(action, *args, "--require-operation-key", **kwargs)

        t.cli = allocate
        try:
            t.create()
        finally:
            t.cli = cli
    else:
        t.create()


def send(c, tool, key, content=None, number=90, path=lab.NAME):
    args = {"file_path": path}
    if content is not None:
        args["content"] = content
    params = {"name": tool, "arguments": args}
    if key is not None:
        params["_meta"] = {KEY: key}
    c._send({"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": params})


def receive(t, c, number):
    reply = json.loads(c._lines.get(timeout=15))
    t.assertEqual(reply["id"], number)
    return reply["result"]


def call(t, c, tool, key=None, content=None, number=90, path=lab.NAME):
    send(c, tool, key, content, number, path)
    return receive(t, c, number)


def view(t, c, number):
    reply = call(t, c, "view_file", number=number)
    t.assertFalse(reply.get("isError", False))
    return reply.get("_meta", {}).get(KEY)


def current(t, guarded):
    if guarded:
        key = t.status()["next_operation_key"]
        t.assertEqual(len(key), 64)
        return key
    return "a" * 64


def apply(t, tool, key, content=None):
    with t.client() as c:
        reply = call(t, c, tool, key, content)
        t.assertFalse(reply.get("isError"), reply)


def lost(t, tool, key, content):
    t.env["TRIAL_PROBE"] = str(t.base)
    with t.client() as c:
        (t.base / "armed").touch()
        send(c, tool, key, content)
        entered = t.base / "entered"
        until(lambda: entered.is_file() and entered.read_text() == "recorded")
        receipt = json.loads(t.record.read_text())["task"]["operations"][-1]
        t.assertEqual(receipt["outcome"]["status"], "allowed")
        t.assertEqual(receipt["outcome"]["ledger_hash"], logs(t.work)[-1]["entry_hash"])
        c._proc.kill()
        t.assertEqual(c._proc.wait(timeout=5), -9)
        t.assertIsNone(c._lines.get(timeout=5))
    del t.env["TRIAL_PROBE"]
    return receipt


def exercise(t, tool, change, guarded):
    t.setUp()
    create(t, guarded)
    if tool == "undo_last_edit":
        apply(t, "write_file", current(t, guarded), lab.AFTER)
    key = current(t, guarded)
    first = lost(t, tool, key, lab.AFTER if tool == "write_file" else None)
    if change == "revision":
        t.cli("goal", t.id, "--clear")
    if tool == "write_file":
        t.assertEqual(t.file.read_text(), lab.AFTER)
        apply(t, "undo_last_edit", current(t, guarded))
        retry = OTHER if change == "arguments" else lab.AFTER
    else:
        t.assertEqual(t.file.read_text(), lab.BEFORE)
        apply(t, "write_file", current(t, guarded), OTHER)
        retry = None
    journal = records(t.work)
    target = t.file.read_bytes()
    possible = current(t, guarded)
    with t.client() as c:
        reply = call(t, c, tool, key, retry)
    report = t.status()
    op = report["operations"][-1]
    t.assertEqual(op["revision"], 2 if change == "revision" else 1)
    t.assertNotEqual(op["id"], first["id"])
    t.assertNotEqual(op["session"], first["session"])
    t.assertEqual(first["outcome"], next(x["outcome"] for x in report["operations"] if x["id"] == first["id"]))
    t.assertEqual(report["delivery"], "unknown")
    t.assertEqual(t.output.read_text(), lab.BEFORE)
    row = logs(t.work)[-1]
    t.assertEqual(row["entry_hash"], op["outcome"]["ledger_hash"])
    return dict(tool=tool, change=change, reply_lost=True, new_session=True,
                refused=bool(reply.get("isError")), ledger=row["status"],
                no_writes=not row["files_written"], bytes_preserved=t.file.read_bytes() == target,
                journal_preserved=records(t.work) == journal, first_preserved=True,
                key_preserved=report["next_operation_key"] == possible if guarded else None,
                linked_to_original=op.get("reference") == first["id"],
                arguments_match=op["arguments_sha256"] == first["arguments_sha256"])


if __name__ == "__main__":
    guarded = sys.argv[1] == "guarded"
    rows = []
    for tool, change in [("write_file", "same"), ("write_file", "arguments"),
                         ("write_file", "revision"), ("undo_last_edit", "same"),
                         ("undo_last_edit", "revision")]:
        fixture = lab.Trial()
        try:
            rows.append(exercise(fixture, tool, change, guarded))
        finally:
            fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "guarded": guarded, "cases": rows}, indent=2), flush=True)
    bad = [r for r in rows if not (r["refused"] and r["ledger"] == "blocked" and r["no_writes"]
           and r["bytes_preserved"] and r["journal_preserved"] and r["linked_to_original"]
           and r["key_preserved"] and r["arguments_match"] == (r["change"] != "arguments"))]
    if bad:
        raise AssertionError(f"{len(bad)} unsafe retries")
