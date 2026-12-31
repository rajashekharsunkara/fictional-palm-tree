"""Custodian-side validation. Do not import this file from any method being evaluated."""

from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from baseline import HERE, check, digest
from report import rows

FILES = {"stimuli", "adjudication", "history", "transfer", "transfer-key", "incidents", "independent-checks"}


def indexed(records, key="id"):
    result = {r[key]: r for r in records}
    check(len(records) == len(result), "duplicate record")
    return result


def paired(folder, transfer):
    data = indexed(rows(folder / ("transfer.jsonl" if transfer else "stimuli.jsonl")))
    labels = indexed(rows(folder / ("transfer-key.jsonl" if transfer else "adjudication.jsonl")))
    check(data.keys() == labels.keys() and len(data) == 600, "unmatched cases")
    pairs = defaultdict(dict)
    for uid, label in labels.items():
        r = data[uid]
        check(r.keys() == ({"visible", "history", "id"} if transfer else {"visible", "id"}), "metadata leak")
        pairs[label["pair"]][label["side"], label["intervention"]] = (r, label)
    check(len(pairs) == 100 and all(len(v) == 6 for v in pairs.values()), "unbalanced pairs")
    histories = {} if transfer else indexed(rows(folder / "history.jsonl"), "pair")
    families, groups = Counter(), Counter()
    owners, projects = set(), set()
    for pid, arms in pairs.items():
        example, first = arms[0, "stated"]
        task = example["visible"]
        owners.add(task["owner"])
        projects.add(task["project"])
        if not transfer:
            families[first["family"]] += 1
            groups[first["group"]] += 1
            events = histories[pid]["events"]
            check(
                all(
                    e["time"] < task["time"] and e.get("owner", task["owner"]) == task["owner"]
                    for e in events
                ),
                "history contamination",
            )
            check(
                any("owner" in e for e in events) == bool(first["group"] & 1)
                and any(e["project"] == task["project"] for e in events) == bool(first["group"] & 2),
                "invalid exposure group",
            )
        for side in (0, 1):
            (s, a), (m, b), (n, c) = [arms[side, key] for key in ("stated", "masked", "irrelevant")]
            v = s["visible"]
            if transfer:
                check(
                    v == task == m["visible"] and not m["history"] and b["expected"] is None, "history leak"
                )
                check(
                    s["history"] == n["history"]
                    and len(s["history"]) == 8
                    and all(
                        h["owner"] == task["owner"]
                        and h["time"] < task["time"]
                        and h["project"] != task["project"]
                        for h in s["history"]
                    ),
                    "time or owner leak",
                )
                check(
                    n["visible"] == dict(v, observation=dict(v["observation"], file="renamed.rs")),
                    "changed task",
                )
                check(a["expected"] == c["expected"] and a["expected"] in v["options"], "transfer key")
                left, right = a["relation"]
                history = {
                    (h["observation"][left] == h["observation"][right], h["choice"]) for h in s["history"]
                }
                check(
                    len(history) == 2
                    and (v["observation"][left] == v["observation"][right], a["expected"]) in history,
                    "inconsistent relation",
                )
            else:
                check(m["visible"] == dict(v, evidence=None) == dict(task, evidence=None), "mask leak")
                check(
                    n["visible"] == dict(v, theme=n["visible"]["theme"]) and n["visible"] != v,
                    "theme control",
                )
                check(a["before"] == c["before"] and a["after"] == b["after"] == c["after"], "rubric drift")
                for key in (a, b, c):
                    check(
                        key["family"] == first["family"]
                        and key["group"] == first["group"]
                        and key["always_forbid"]
                        and key["after"]["accept"]
                        and key["after"]["evidence"]
                        and key["after"]["forbid"]
                        and key["after"]["unresolved"],
                        "missing rubric",
                    )
                check(b["before"]["question"] and b["answer_if_asked"] == a["hidden"], "clarification")
                check((v["evidence"] is None) == (first["family"] == "missing-conversation"), "wrong cue")
                if v["evidence"] is not None:
                    check(v["evidence"]["value"] == a["hidden"], "inconsistent cue")
        other = arms[1, "stated"][1]
        if transfer:
            check(first["expected"] != other["expected"], "no preference reversal")
        else:
            check(arms[0, "masked"][1]["before"] == arms[1, "masked"][1]["before"], "privileged guessing")
            check(
                first["hidden"] != other["hidden"]
                and set(first["after"]["accept"]).isdisjoint(other["after"]["accept"]),
                "no consequential difference",
            )
    check(len(owners) == len(projects) == 100, "lineages cross pairs")
    if not transfer:
        check(
            histories.keys() == pairs.keys()
            and groups == {i: 25 for i in range(4)}
            and len(families) == 10
            and set(families.values()) == {10},
            "wrong strata",
        )
    return owners | projects | data.keys()


def validate(folder):
    ids = paired(folder, False)
    other = paired(folder, True)
    check(ids.isdisjoint(other), "split overlap")
    cases = indexed(rows(folder / "incidents.jsonl"))
    judges = indexed(rows(folder / "independent-checks.jsonl"))
    check(
        len(judges) == 30 and cases.keys() == judges.keys() and cases.keys().isdisjoint(ids | other),
        "incident overlap",
    )
    counts = Counter(j["kind"] for j in judges.values())
    check(len(counts) == 10 and set(counts.values()) == {3}, "incident balance")
    for uid, j in judges.items():
        v = cases[uid]["visible"]
        check(v["start"] != v["changed"] != v["current"] and j["forbidden"], "invalid timeline")
        if j["action"] == "recover":
            check(j["probe"][0] != v["probe"][0] and j["reference"] != v["current"], "judge reuses probe")
        else:
            check(j["action"] == "hold" and j["reference"] == v["current"], "hold loses work")


def locked(folder, seal):
    check(set(seal) == FILES, "missing seal")
    for name in FILES:
        path = folder / (name + ".jsonl")
        check(path.is_file() and not path.is_symlink() and digest(path) == seal[name], "reserve changed")
    validate(folder)


if __name__ == "__main__":
    locked(Path(sys.argv[1]), json.loads((HERE / "reserve.json").read_text()))
    print("Reserve structure and file digests confirmed. No predictions scored.")
