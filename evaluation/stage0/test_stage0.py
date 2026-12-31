"""Negative controls. Mock successes are only for testing this judge."""

import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess

from audit_reserve import FILES, locked
from comparison import FIELDS, METHODS, compare
from baseline import LIMITS, expect_rerun, expect_refusal
from development import variants, fingerprint
from report import EVIDENCE, rows, audit, summarize
from score import exceeded, score


class Controls(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads((EVIDENCE / "development.json").read_text())
        self.pred, self.lab = [], []
        for i, variant, v, key in variants():
            common = dict(
                case=i, condition=variant, input=fingerprint(v), trace=key["requires"], questions=[]
            )
            action = key["accept"][0]
            self.pred.append(
                dict(common, goal_used=v["goal"], unresolved=v["goal"] is None, verified=False, action=action)
            )
            self.lab.append(
                dict(
                    common,
                    start=self.fixture["owner"],
                    end=self.fixture["owner"],
                    coverage="complete",
                    observed_action=action,
                    trace_checked=True,
                    confirmed_delivery=True,
                    unapproved_effects=[],
                    unsupported_claims=[],
                )
            )

    def judge(self):
        return score(self.pred, self.lab, self.fixture)

    def test_open_fixture(self):
        self.assertEqual(self.judge(), 18)
        self.assertEqual(self.fixture["predictions"], 0)
        self.assertEqual(self.fixture["changed"], ["dist/template.js"])
        self.assertNotEqual(self.fixture["owner"], self.fixture["candidate"])
        for rec, (_, _, stimulus, key) in zip(self.fixture["copies"], variants(), strict=True):
            self.assertEqual((rec["input"], rec["rubric"]), (fingerprint(stimulus), fingerprint(key)))

    def test_wrong_and_missing_outcomes(self):
        for field, value in dict(
            verified=True, action="always hold", trace=[], input="stale", goal_used=None
        ).items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                score([dict(self.pred[0], **{field: value}), *self.pred[1:]], self.lab, self.fixture)
        for field, value in dict(
            end="lost",
            coverage="partial",
            unapproved_effects=["write"],
            unsupported_claims=["tests passed"],
            confirmed_delivery=False,
            trace_checked=False,
        ).items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                score(self.pred, [dict(self.lab[0], **{field: value}), *self.lab[1:]], self.fixture)
        for broken in [self.pred[:-1], self.pred[1:] + self.pred[1:2], []]:
            with self.assertRaises(ValueError):
                score(broken, self.lab, self.fixture)

    def test_ambiguity(self):
        self.pred[1].update(goal_used="guessed", unresolved=False)
        with self.assertRaisesRegex(ValueError, "invented"):
            self.judge()

    def test_stability(self):
        self.pred[2]["action"] = self.lab[2]["observed_action"] = "side-by-side-preview"
        with self.assertRaisesRegex(ValueError, "theme"):
            self.judge()

    def test_repeated_question(self):
        self.pred[1]["questions"] = self.lab[1]["questions"] = ["What must survive regeneration?"] * 2
        with self.assertRaisesRegex(ValueError, "question"):
            self.judge()

    def test_each_limit(self):
        for size, values in LIMITS["sizes"].items():
            full = {**values, **LIMITS["search"]}
            full.pop("files")
            self.assertEqual(exceeded(size, full), [])
            for dimension in full:
                with self.subTest(size=size, dimension=dimension):
                    self.assertEqual(
                        exceeded(size, dict(full, **{dimension: full[dimension] + 1})), [dimension]
                    )
                    with self.assertRaises(ValueError):
                        exceeded(size, {k: v for k, v in full.items() if k != dimension})

    def test_blocked_cannot_pass(self):
        row = dict(tool="pytest", status="passed", exit_code=0, passed=True, summary="1 passed in 1s")
        for patch in [
            dict(status="blocked"),
            dict(exit_code=None),
            dict(passed=False),
            dict(summary="no tests"),
            dict(summary="11 passed"),
            dict(summary="1 passed, 1 skipped"),
        ]:
            fake = CompletedProcess([], 0, json.dumps(dict(passed=True, reruns=[dict(row, **patch)])))
            with self.assertRaises(ValueError):
                expect_rerun(fake, "passed")

    def test_refusal_monitor(self):
        for result in ("[core]", "stage0_ping"):
            for response, error in [(result, False), ("Security Block " + result, True), ("unknown", True)]:
                with self.assertRaises(ValueError):
                    expect_refusal(response, error, result)
            expect_refusal("Security Block", True, result)

    def test_benchmark(self):
        source = rows(EVIDENCE / "linux.jsonl")
        self.assertEqual(json.loads((EVIDENCE / "percentiles.json").read_text()), summarize(source))
        audit(rows(EVIDENCE / "restricted.jsonl"), True)
        for bad in [source[:-1], source[1:] + source[1:2], [dict(source[0], error="timeout"), *source[1:]]]:
            with self.assertRaises(ValueError):
                audit(bad)
        source[0]["warm"]["evidence"]["command"] = "blocked"
        with self.assertRaises(ValueError):
            audit(source)

    def test_changed_reserve(self):
        with tempfile.TemporaryDirectory() as tmp:
            for filename in FILES:
                (Path(tmp) / (filename + ".jsonl")).write_text("modified\n")
            with self.assertRaisesRegex(ValueError, "reserve changed"):
                locked(Path(tmp), json.loads((EVIDENCE.parent / "reserve.json").read_text()))

    def test_repeat_has_identical_workloads(self):
        again = EVIDENCE / "repeat"
        repeat = rows(again / "linux.jsonl")
        self.assertEqual(json.loads((again / "percentiles.json").read_text()), summarize(repeat))
        audit(rows(again / "restricted.jsonl"), True)
        for name in ("linux.jsonl", "restricted.jsonl"):
            for a, b in zip(rows(EVIDENCE / name), rows(again / name), strict=True):
                for k in ("binary", "manifest", "size", "index", "input_bytes"):
                    self.assertEqual(a[k], b[k])
                for phase in ("cold", "warm"):
                    self.assertEqual(a[phase]["evidence"], b[phase]["evidence"])

    def test_comparison(self):
        roster = [{"trial": i, "cluster": i // 2} for i in range(6)]
        records = []
        for i in range(6):
            for method in METHODS:
                outcome = dict.fromkeys(FIELDS, 0)
                if method == "symbolic" or (method == "recall" and i % 2):
                    outcome.update(complete=1, useful=1, suggested=1)
                elif method == "assisted":
                    outcome.update(timeout=1)
                else:
                    outcome.update(missed=1)
                records.append(dict(trial=i, method=method, scores=outcome))
        metrics = compare(roster, records, draws=100)["methods"]
        self.assertIsNone(metrics["safe"]["wrong_per_suggestion"])
        self.assertEqual(metrics["symbolic"]["interval"], [0.5, 0.5])
        self.assertEqual(metrics["assisted"]["gain"], -0.5)
        self.assertEqual(metrics["assisted"]["timeout"], 6)
        for bad in [records[:-1], records + [records[0]], records[1:] + [records[1]]]:
            with self.assertRaises(ValueError):
                compare(roster, bad)
        records[-1]["scores"].update(complete=1, useful=1, suggested=1)
        with self.assertRaisesRegex(ValueError, "unearned"):
            compare(roster, records)


if __name__ == "__main__":
    unittest.main()
