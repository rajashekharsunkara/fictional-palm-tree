"""Score the predeclared guest checks separately from readiness. Exit 2 on missing data."""

import json
from pathlib import Path
import re
import sys

E = Path(__file__).parent / "evidence"
GUARDS = {
    **dict.fromkeys(
        (
            "unknown_and_worker",
            "parallel_roots",
            "write_undo_restart",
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
    **dict.fromkeys(("member_guarded", "sender_guarded", "root_guarded"), "refused"),
    "overlapping_edit": "busy",
    "recheck_guarded": 0,
    "lock_guarded": dict(during="in_progress", after="completed", error=False),
    "restore_guarded": "blocked",
    **{
        f"guarded_{phase}_{n}": dict(
            response="blocked" if n == 1 else "uncertain", changed=n == 2
        )
        for phase in ("prepared", "committed")
        for n in (1, 2)
    },
}
CONTROLS = {
    **dict.fromkeys(
        ("member_disabled", "sender_disabled", "root_disabled"), "accepted"
    ),
    "lock_disabled": dict(during="incomplete", after="incomplete", error=True),
    "recheck_disabled": 1,
    "receipt_committed_1": dict(response="uncertain", changed=True),
    "restore_rollback": "ok",
}


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def check(folder, scope):
    if scope not in ("guest", "controls", "readiness"):
        raise ValueError("unknown scope")
    for n in (1, 4):
        expected = dict(workers=n, cases=GUARDS | CONTROLS | {"restore_all": "ok"})
        for label in ("final", "repeat"):
            raw = (folder / f"{label}{n}.json").read_bytes()
            actual = json.loads(raw, object_pairs_hook=unique)
            if json.dumps(actual, sort_keys=True) != json.dumps(
                expected, sort_keys=True
            ):
                raise ValueError(f"changed {label}{n}")
            if label == "final":
                first = raw
            elif raw != first:
                raise ValueError("different repeats")
        print(
            f"{n} workers · twice · {len(GUARDS)} scoped outcomes · {len(CONTROLS)} adverse controls · full rollback admitted"
        )
    if scope == "controls":
        print("Adverse effects confirmed · " + ", ".join(CONTROLS))
        return 1
    if scope == "readiness":
        text = (folder / "workspace.txt").read_text()
        groups = re.findall(
            r"test result: .*?(\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out",
            text,
        )
        if len(groups) != 25 or [sum(map(int, col)) for col in zip(*groups)] != [
            270,
            32,
            0,
            0,
            0,
        ]:
            raise ValueError("host suite changed")
        print(
            "Blocked · complete rollback · host without enrollment 270 passed, 32 failed, 0 ignored or filtered"
        )
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(check(Path(sys.argv[2]) if len(sys.argv) > 2 else E, sys.argv[1]))
    except (IndexError, ValueError, OSError) as e:
        print("Unverified", type(e).__name__, file=sys.stderr)
        sys.exit(2)
