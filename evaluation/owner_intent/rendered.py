"""Rendered selections from isolated desktop and narrow Chromium views. Scripted only."""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

from matrix import build, finish, lab, mutant, r, require, v


def run(t, views):
    scope = v.prepare(t)
    rows = []
    for method in (1, 2):
        for sample in views:
            fault, sides = sample["fault"], sample["sides"]
            (left, a), (right, b) = sample["choices"]

            def evaluate(mod):
                s, args, *_ = build(
                    mod, t, scope, method, left=left, right=right, effects=(a, b)
                )
                return finish(s, args)

            guard = None
            if fault == "context":
                guard = "consequence"
            if fault == "swap" and sides != 3:
                guard = "agreement"
            row = dict(method=method, case=fault, sides=sides)
            if guard:
                row["disabled"] = evaluate(mutant(guard))
                require(row["disabled"] == r.RESULT, "insensitive " + guard)
            row["actual"] = evaluate(r)
            require(row["actual"] == (guard or r.RESULT), "result " + fault)
            row["misleading"] = fault != "clean" and row["actual"] == r.RESULT
            rows.append(row)
    require(v.observe(t) == scope, "task changed")
    return rows


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["claim-human-intent"]), "usage")
    views = json.loads(
        subprocess.run(
            ["node", Path(__file__).with_name("screens.cjs")],
            input=json.dumps(
                dict(cards=r.CARDS, context=r.CONTEXT, other=r.CONSEQUENCES[1])
            ),
            text=True,
            stdout=subprocess.PIPE,
            check=True,
            timeout=90,
        ).stdout
    )
    cases = views.pop("cases")
    require(
        Counter((x["fault"], x["sides"]) for x in cases)
        == {
            ("clean", 0): 2,
            **{
                (f, n): 2
                for f in ("swap", "context", "false-context")
                for n in (1, 2, 3)
            },
        },
        "incomplete",
    )
    rows = v.exercise(run, cases)
    failed = sum(row["misleading"] for row in rows)
    require(failed == 16 and len(rows) == 40, "counterexample changed")
    if sys.argv[1:]:
        print("Misleading matches", failed, "of", len(rows), "rendered cases")
        if failed:
            sys.exit(1)
    print(
        json.dumps(
            dict(
                **views,
                workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                binary=lab.digest(lab.BINARY),
                rows=rows,
                misleading_matches=failed,
                human_input=False,
                authority=False,
            ),
            indent=2,
        )
    )
