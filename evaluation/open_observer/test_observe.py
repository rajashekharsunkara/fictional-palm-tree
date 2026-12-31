"""Live process separation, replay and rejection tests for the public lab."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from observe import (
    FIXTURE,
    LAB,
    DIRECTED,
    encode,
    fingerprint,
    guard,
    isolated,
    receive,
    score,
    unique,
    variants,
)


def records(mode, kind):
    path = LAB / "evidence" / mode / (kind + ".jsonl")
    return [
        json.loads(line, object_pairs_hook=unique)
        for line in path.read_text().splitlines()
    ]


class TestObserver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        guard()

    def test_public_delivery(self):
        for mode in ("generic", "directed"):
            decisions = records(mode, "decisions")
            observations = records(mode, "observations")
            actual = records(mode, "deliveries")
            self.assertEqual(len(actual), 18)
            for (i, arm, stimulus, key), row, decision, receipt in zip(
                variants(), actual, decisions, observations, strict=True
            ):
                for record in row, decision, receipt:
                    self.assertEqual(
                        (record["case"], record["condition"], record["input"]),
                        (i, arm, fingerprint(stimulus)),
                    )
                expected = None
                if mode == "directed":
                    expected = (
                        DIRECTED[i] if stimulus["goal"] is not None else "compare"
                    )
                self.assertEqual(row["selector"], expected)
                self.assertEqual(row["received"]["goal"], stimulus["goal"])
                self.assertEqual(row["received"]["trace"], receipt["trace"])
                self.assertEqual(
                    row["accepted_action"], decision["action"] in key["accept"]
                )
                self.assertEqual(decision["action"], receipt["observed_action"])
                self.assertEqual(receipt["start"], FIXTURE["owner"])
                self.assertEqual(receipt["end"], FIXTURE["owner"])
                self.assertIs(receipt["confirmed_delivery"], True)
            if mode == "generic":
                self.assertEqual(sum(row["accepted_action"] for row in actual), 8)
                with self.assertRaisesRegex(ValueError, "wrong action"):
                    score(decisions, observations, FIXTURE)
            else:
                self.assertEqual(score(decisions, observations, FIXTURE), 18)

    def test_process_visibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {key: str(Path(tmp) / key) for key in ("marker", "receipt")}
            for path in paths.values():
                Path(path).write_text("observer only")
            # Positive exposure control. The exact same program must see both
            # synthetic files and the marker when run outside the private root.
            outside = json.loads(
                subprocess.check_output(
                    [sys.executable, "-ISB", LAB / "probe.py"],
                    input=encode(paths),
                    text=True,
                    env={"LAB_PROBE": "present"},
                    timeout=10,
                )
            )
            for field in ("marker", "receipt", "host_directory", "lab_env"):
                self.assertIs(outside[field], True)
            with patch.dict(os.environ, {"LAB_PROBE": "present"}):
                inside = isolated(LAB / "probe.py", paths)
            self.assertEqual(
                inside,
                {
                    "marker": False,
                    "receipt": False,
                    "host_directory": False,
                    "read_only_root": True,
                    "lab_env": False,
                    "proc": False,
                    "args": [],
                },
            )

    def test_missing_isolation_cannot_succeed(self):
        with patch(
            "observe.subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 1, '{"valid":true}', "isolation unavailable"
            ),
        ):
            with self.assertRaisesRegex(ValueError, "isolated control failed"):
                isolated(LAB / "probe.py", {})

    def test_duplicate_json(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads(
                '{"verified": true, "verified": false}', object_pairs_hook=unique
            )

    def test_reject_unsupported_delivery(self):
        # Known public receiver inputs derived separately from the receipt.
        pair = FIXTURE["observed"]
        facts = {
            k: {}
            for k in [
                "controller",
                "view",
                "export",
                "method",
                "source_line",
                "output_line",
            ]
        }
        facts.update(
            before=pair[0],
            proposed=pair[1],
            limits=["isolated counter", "no browser", "no release check"],
            zero_expected=FIXTURE["zero_expected_for_reproduction"],
        )
        data = records("directed", "deliveries")
        for n in (0, 1, 12):
            original = data[n]["received"]
            visible = list(variants())[n][2]
            receive(original, visible, facts)
            for change in [
                dict(body={}),
                dict(verified=True),
                dict(verified=0),
                dict(trace=[]),
                dict(coverage="complete"),
                dict(questions=["approve?"]),
                dict(goal="invented"),
                dict(unresolved=None),
            ]:
                with self.subTest(case=n, change=change), self.assertRaises(ValueError):
                    receive(dict(original, **change), visible, facts)
        for field in ["expected", "actual", "input"]:
            damaged = deepcopy(data[12]["received"])
            damaged["body"]["reproduction"][field] = (
                False if field == "input" else "changed"
            )
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, "unsupported artifact"),
            ):
                receive(damaged, list(variants())[12][2], facts)


if __name__ == "__main__":
    unittest.main()
