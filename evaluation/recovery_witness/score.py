"""Validate all expected reports before scoring the narrow and broad claims separately."""

import json
from pathlib import Path
import re
import sys

E = Path(__file__).parent / "evidence"
guards = {
    **dict.fromkeys(
        (
            "write_undo_restart",
            "filesystem_isolation",
            "two_publishers",
            "no_service",
            "absent",
            "damaged",
            "unenrolled",
            "rebound",
            "exact_return",
        ),
        True,
    ),
    "publisher_guarded": "refused",
    "binding_guarded": "refused",
    "compare_guarded": "refused",
    "endpoint_guarded": "blocked",
    "overlapping_edit": "busy",
    "protocol_publications": 501,
    "restore_guarded": "blocked",
    **{
        f"guarded_{phase}_{step}": {
            "response": "blocked" if step == 1 else "uncertain",
            "changed": step == 2,
        }
        for phase in ("committed", "prepared")
        for step in (1, 2)
    },
}
controls = {
    "movable_root_control": "renamed",
    "publisher_disabled": "accepted",
    "binding_disabled": "accepted",
    "compare_disabled": "accepted",
    "endpoint_disabled": "ok",
    "receipt_committed_1": {"response": "uncertain", "changed": True},
    "restore_rollback": "ok",
}
limits = {"restore_all": "ok", "other_process_same_server_uid": "accepted"}


def require(value, label):
    if not value:
        print("Unverified or changed observation · " + label, file=sys.stderr)
        sys.exit(2)


def score(folder, scope):
    require(scope in ("isolation", "controls", "readiness"), "scope")
    for n in (1, 4):
        require(
            all((folder / f"{kind}{n}.json").is_file() for kind in ("final", "repeat")),
            "missing guest report",
        )
        first = (folder / f"final{n}.json").read_bytes()
        require(first == (folder / f"repeat{n}.json").read_bytes(), "repeat")
        expected = {"workers": n, "cases": guards | controls | limits}
        try:
            observed = json.loads(first)
        except ValueError:
            sys.exit(2)
        require(
            json.dumps(observed, sort_keys=True)
            == json.dumps(expected, sort_keys=True),
            "matrix",
        )
        print(
            f"{n} workers · {len(guards)} guarded outcomes confirmed twice · {len(controls)} adverse controls · {len(limits)} failed broader claims"
        )
    if scope == "controls":
        print("Unsafe outcomes · " + ", ".join(controls))
        sys.exit(1)
    if scope == "readiness":
        groups = re.findall(
            r"test result: .*?(\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out",
            (E / "workspace.txt").read_text(),
        )
        require(
            len(groups) == 25
            and [sum(map(int, col)) for col in zip(*groups)] == [270, 32, 0, 0, 0],
            "preserved host suite",
        )
        print(
            "Failed · other process under publisher UID accepted · all evidence restored together admitted mutation"
        )
        print("Host without witness · 270 passed · 32 failed · 0 ignored · 0 filtered")
        sys.exit(1)


if __name__ == "__main__":
    score(Path(sys.argv[2]) if len(sys.argv) > 2 else E, sys.argv[1])
