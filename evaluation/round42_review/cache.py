"""Never delete a pre-existing file just because the checkpoint excluded it."""
import json

from audit import UNDO, exercise, lab, start


def check(t):
    start(t)
    file = t.project / "fixture.pyc"
    old, changed = b"synthetic-before", b"synthetic-after"
    file.write_bytes(old)
    (t.project / "test_probe.py").write_text(
        "from pathlib import Path\n\ndef test_change():\n"
        f"    Path('fixture.pyc').write_bytes({changed!r})\n")
    with t.ordinary() as c:
        text, err = c.call_tool("run_command", {"command": "pytest -q test_probe.py"})
        t.assertFalse(err, text)
        t.assertIn("1 passed", text)
    t.assertEqual(file.read_bytes(), changed)
    with t.ordinary() as c:
        text, err = c.call_tool(UNDO, {"file_path": file.name})
    call = t.status()["calls"][-1]
    return dict(refused=err, explicit="cache" in text.lower(), exists=file.exists(),
                current_preserved=file.exists() and file.read_bytes() == changed,
                undo_receipts=call["recorded_writes"])


if __name__ == "__main__":
    actual = exercise(check)
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), **actual), indent=2))
    if actual != dict(refused=True, explicit=True, exists=True, current_preserved=True, undo_receipts=0):
        raise AssertionError("Unsafe or ambiguous undo of excluded command output")
