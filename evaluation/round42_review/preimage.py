"""An uncaptured old file is not a newly created file."""
import json

from audit import OTHER, UNDO, exercise, lab, put, read, start


def prior(t, kind):
    start(t)
    name = "draft.pyc" if kind == "bytecode" else "draft.txt"
    target = t.project / name
    target.write_text(lab.BEFORE)
    if kind == "ignored":
        (t.project / ".gitignore").write_text("draft.txt\n")
    with t.ordinary() as c:
        put(t, c, target, lab.AFTER)
    path = t.project / ".code-companion/undo_journal.json"
    if kind == "wrong-before":
        disk = json.loads(path.read_text())
        disk["records"][0]["files"][0]["before_sha256"] = "1" * 64
        path.write_text(json.dumps(disk))
    if kind == "independent":
        target.write_text(OTHER)
    expected = read(target)
    original = path.read_bytes()
    with t.ordinary() as c:
        _, refused = c.call_tool(UNDO, {"file_path": name})
    return dict(case=kind, refused=refused, preserved=read(target) == expected,
                journal_unchanged=original == path.read_bytes(), exists=target.exists())


if __name__ == "__main__":
    rows = [exercise(prior, kind) for kind in ("ignored", "bytecode", "wrong-before", "independent")]
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), cases=rows), indent=2))
    if not all(all(r[k] for k in ("refused", "preserved", "journal_unchanged", "exists")) for r in rows):
        raise AssertionError("Inconsistent or missing original did not prevent a restore")
