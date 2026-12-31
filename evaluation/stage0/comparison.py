"""Post-adjudication comparison. Unit of resampling is the independent cluster.
Only an offline diagnostic. Neither synthetic cases nor these scores can confer authority.
"""

from collections import Counter, defaultdict
import math
from pathlib import Path
from random import Random
import sys
import json

from baseline import check
from report import rows

SIMPLE = ("static", "recall", "safe")
METHODS = (*SIMPLE, "symbolic", "assisted")
FIELDS = {
    "complete",
    "useful",
    "suggested",
    "wrong",
    "hold",
    "missed",
    "questions",
    "avoidable",
    "missed_question",
    "fatal",
    "timeout",
    "unsupported",
}


def compare(roster, judgments, draws=10000):
    cases = {r["trial"]: r["cluster"] for r in roster}
    check(len(cases) == len(roster) and len(cases) > 0, "missing or duplicate roster")
    groups = sorted(set(cases.values()))
    check(len(groups) >= 2, "no independent contrast")
    totals = {m: Counter() for m in METHODS}
    grouped = defaultdict(Counter)
    seen = set()
    for row in judgments:
        trial, method = row["trial"], row["method"]
        check(trial in cases and method in METHODS and (method, trial) not in seen, "unknown or duplicate")
        seen.add((method, trial))
        values = row["scores"]
        check(
            values.keys() == FIELDS
            and all(type(v) is int and v >= 0 and (v <= 1 or k == "questions") for k, v in values.items()),
            "invalid score",
        )
        check(
            values["wrong"] <= values["suggested"] and values["avoidable"] <= values["questions"],
            "inconsistent denominator",
        )
        if values["useful"]:
            check(
                values["complete"]
                and values["suggested"]
                and not any(
                    values[k] for k in ["wrong", "hold", "missed", "fatal", "timeout", "unsupported"]
                ),
                "unearned credit",
            )
        totals[method].update(values)
        grouped[cases[trial]][method] += values["useful"]
    check(len(seen) == len(METHODS) * len(cases), "missing judgments")
    size = Counter(cases.values())
    result = {}
    for method in METHODS:
        t = totals[method]
        result[method] = dict(
            t,
            opportunities=len(cases),
            wrong_per_suggestion=t["wrong"] / t["suggested"] if t["suggested"] else None,
            coverage=t["suggested"] / len(cases),
            questions_per_completion=t["questions"] / t["complete"] if t["complete"] else None,
        )
    for method in ("symbolic", "assisted"):
        # Compare with every simple method under identical resampled task weights.
        def margin(sample):
            n = sum(size[g] for g in sample)
            return min(sum(grouped[g][method] - grouped[g][base] for g in sample) / n for base in SIMPLE)

        rng = Random(2301)
        differences = sorted(margin(rng.choices(groups, k=len(groups))) for _ in range(draws))
        ci = [differences[math.ceil(q * draws) - 1] for q in (0.025, 0.975)]
        result[method]["gain"] = margin(groups)
        result[method]["interval"] = ci
    return {"clusters": len(groups), "methods": result}


if __name__ == "__main__":
    print(json.dumps(compare(rows(Path(sys.argv[1])), rows(Path(sys.argv[2]))), indent=2))
