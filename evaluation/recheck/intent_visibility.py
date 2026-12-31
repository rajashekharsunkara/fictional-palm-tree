"""Measure collisions in real read-only tool traces across the open development tasks.

A ceiling for deterministic choices given fixed inputs, never a prediction score.
Only the observer sees the rubric. No method sees a case ID or intervention label.
"""

from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from copied_output import BIN, HERE, StdioMcpClient, check, covered_bytes, digest
from development import fingerprint, prepare, variants


def read_trace(work, config):
    env = {key: os.environ[key] for key in ("HOME", "PATH", "LANG", "USER") if key in os.environ}
    env["CODE_COMPANION_CONFIG_DIR"] = str(config)
    trace = []
    with StdioMcpClient(BIN, work, env) as client:
        tools = client.list_tools()
        check(len(tools) == 24, "unexpected tool inventory")
        for filename, marker in (
            ("src/template.js", " item${plural} left"),
            ("dist/template.js", " task${plural} left"),
            ("src/view.js", "self.template.itemCounter(parameter)"),
            ("src/controller.js", "todos.active"),
        ):
            pages = []
            line_count = len((work / filename).read_text().splitlines())
            for first in range(1, line_count + 1, 150):
                params = {
                    "file_path": filename,
                    "start_line": first,
                    "end_line": min(first + 149, line_count),
                }
                text, error = client.call_tool("view_file", params)
                check(not error and "[Output capped" not in text, "incomplete read of " + filename)
                pages.append(text)
                trace.append(["view_file", params, text.replace(str(work), "<trial>")])
            check(any(marker in text for text in pages), "missing content in " + filename)
    return fingerprint(trace)


def ceiling(groups):
    # At most one deterministic decision for a given observation. Multiple
    # acceptable actions for one task count once for each possible decision.
    return sum(max(counts.values()) for counts in groups.values())


def run(checkout, root):
    expected = json.loads((HERE / "evidence/development.json").read_text())
    start = root / "owner"
    prepare(checkout, start)
    check(fingerprint(covered_bytes(start)) == expected["owner"], "changed owner copy")
    records = []
    for i, condition, visible, key in variants():
        with tempfile.TemporaryDirectory(dir=root) as case_dir:
            project = Path(case_dir) / "project"
            shutil.copytree(start, project)
            transcript = read_trace(project, Path(case_dir) / "cfg")
            check(fingerprint(covered_bytes(project)) == expected["owner"], "read changed project")
            records.append((i, condition, visible, key, transcript))
    check(len(records) == 18, "incomplete development set")
    check(fingerprint(covered_bytes(start)) == expected["owner"], "changed original")
    report = {"binary": digest(BIN), "sessions": len(records), "predictions": 0, "conditions": {}}
    for arm in ("stated", "masked", "irrelevant"):
        calls, augmented = defaultdict(Counter), defaultdict(Counter)
        for _, condition, v, key, trace in records:
            if condition == arm:
                observations = (trace, v["operation"])
                calls[observations].update(set(key["accept"]))
                augmented[observations + (v["goal"],)].update(set(key["accept"]))
        report["conditions"][arm] = {
            "distinct_traces": len(calls),
            "upper_bound_tools_only": ceiling(calls),
            "upper_bound_with_separate_goal": ceiling(augmented),
        }
    report["trace_digests"] = sorted({r[-1] for r in records})
    return report


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(Path(sys.argv[1]).resolve(), Path(tmp)), indent=2))
