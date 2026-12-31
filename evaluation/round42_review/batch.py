"""Check every file in a real multi-file command and restart undo."""
import json

from audit import UNDO, exercise, lab, read, start


def batch(t):
    start(t)
    (t.project / "second.txt").write_text(lab.BEFORE)
    (t.project / "test_edit.py").write_text(
        "from pathlib import Path\n\ndef test_edit():\n"
        "    for name in ('target.txt', 'second.txt'):\n"
        f"        Path(name).write_text({lab.AFTER!r})\n")
    with t.ordinary() as c:
        text, err = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        t.assertFalse(err, text)
        t.assertIn("1 passed", text)
    cache = t.project / ".pytest_cache"
    def saved():
        return {str(p.relative_to(cache)): p.read_bytes() for p in cache.rglob("*") if p.is_file()}
    initial = saved()
    t.assertTrue(initial)
    with t.ordinary() as c:
        text, err = c.call_tool(UNDO, {})
        if err:
            print(json.dumps({"binary": lab.digest(lab.BINARY), "undo_error": text,
                              "restored": sum(read(t.project / n) == lab.BEFORE
                                              for n in ("target.txt", "second.txt"))}, indent=2))
        t.assertFalse(err, text)
        t.assertIn("cache", text.lower())
    t.assertEqual(initial, saved())
    for name in ("target.txt", "second.txt"):
        t.assertEqual(read(t.project / name), lab.BEFORE)
    path = t.project / ".code-companion/undo_journal.json"
    data = json.loads(path.read_text())
    original = t.status()["calls"]
    t.assertEqual([call["completion"] for call in original], ["completed", "completed"])
    t.assertGreaterEqual(original[1]["recorded_writes"], 2)
    row, = data["records"]
    t.assertEqual(len(row["files"]), original[0]["recorded_writes"])
    for f in row["files"]:
        t.assertEqual(f["undone"], not f["path"].startswith(".pytest_cache/"))
    with t.ordinary() as c:
        for args in ({}, {"file_path": ".pytest_cache/.gitignore"}):
            text, err = c.call_tool(UNDO, args)
            t.assertTrue(err, text)
            t.assertIn("cache", text.lower())
    t.assertEqual(initial, saved())
    mutation, = [f for f in row["files"] if f["path"] == "second.txt"]
    mutation["before_sha256"] = "0" * 64
    path.write_text(json.dumps(data))
    observed = t.status()["calls"][:2]
    return dict(original=[c["completion"] for c in original],
                damaged=[c["completion"] for c in observed],
                receipts=[c["recorded_writes"] for c in observed])


if __name__ == "__main__":
    report = exercise(batch)
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), **report), indent=2))
    if report["damaged"] != ["unknown", "unknown"]:
        raise AssertionError("One matching path hid a contradictory second restore")
