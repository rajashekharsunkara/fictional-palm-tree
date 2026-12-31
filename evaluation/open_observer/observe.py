"""Linux measurement of the public fixture. No access to reserved examples."""

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage0"))
from baseline import BIN, HERE, StdioMcpClient, check, digest
from development import counter, fingerprint, manifest, prepare, variants
from score import score

LAB = Path(__file__).resolve().parent
FREEZE = "5831ba71e6f62989b8c2aa61d2ab70c31f367ce0a549f48d30f647b2434eed2c"
FIXTURE = json.loads((HERE / "evidence/development.json").read_text())
SOURCE, OUTPUT = "src/template.js", "dist/template.js"
MARKERS = {
    "controller": ("src/controller.js", 'render("updateElementCount", todos.active)'),
    "view": ("src/view.js", "self.template.itemCounter(parameter)"),
    "export": (SOURCE, "window.app.Template = Template;"),
    "method": (SOURCE, "Template.prototype.itemCounter = function"),
    "source_line": (SOURCE, " item$" + "{plural} left"),
    "output_line": (OUTPUT, " task$" + "{plural} left"),
}
DIRECTED = ("preview", "callers", "extract", "preserve", "reproduce", "compare")


def guard():
    check(digest(HERE / "SHA256SUMS") == FREEZE, "changed freeze")
    for folder, name in [(HERE, "SHA256SUMS"), (LAB, "PROTOCOL.sha256")]:
        subprocess.run(
            ["/usr/bin/sha256sum", "--quiet", "-c", name], cwd=folder, check=True
        )


def encode(value):
    return json.dumps(value, sort_keys=True, allow_nan=False)


def unique(pairs):
    check(len(dict(pairs)) == len(pairs), "duplicate JSON key")
    return dict(pairs)


def isolated(script, payload, selector=None):
    # Reviewed controls only, on the original Fedora Python 3.15 host.
    command = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
    ]
    for lib in (
        "libpython3.15.so.1.0",
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "ld-linux-x86-64.so.2",
    ):
        command.extend(["--ro-bind", "/usr/lib64/" + lib, "/lib64/" + lib])
    command.extend(
        [
            "--ro-bind",
            "/usr/lib64/python3.15",
            "/usr/lib64/python3.15",
            "--ro-bind",
            "/usr/bin/python3.15",
            "/usr/bin/python3.15",
            "--ro-bind",
            str(script),
            "/control.py",
            "--remount-ro",
            "/",
            "--",
            "/usr/bin/python3.15",
            "-ISB",
            "/control.py",
        ]
    )
    if selector is not None:
        check(selector in DIRECTED, "unknown control")
        command.append(selector)
    proc = subprocess.run(
        command,
        env={},
        input=encode(payload),
        capture_output=True,
        text=True,
        timeout=10,
    )
    check(
        proc.returncode == 0 and not proc.stderr,
        "isolated control failed: " + proc.stderr[:300],
    )
    check(0 < len(proc.stdout) <= 8192, "missing or oversized delivery")
    return json.loads(proc.stdout, object_pairs_hook=unique)


def observe(owner, tmp):
    start = fingerprint(manifest(owner))
    check(start == FIXTURE["owner"], "unexpected source")
    work = tmp / "project"
    shutil.copytree(owner, work)
    launcher = tmp / "read"
    launcher.write_text('#!/bin/sh\nexec "$LAB_BIN" --profile read-only "$@"\n')
    launcher.chmod(0o700)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "LAB_BIN": str(BIN),
        "CODE_COMPANION_CONFIG_DIR": str(tmp / "config"),
    }
    facts = {}
    with StdioMcpClient(launcher, work, env) as client:
        for field, (path, marker) in MARKERS.items():
            lines = (owner / path).read_text().splitlines()
            hits = [
                (i, line.strip()) for i, line in enumerate(lines, 1) if marker in line
            ]
            check(len(hits) == 1, "ambiguous source location")
            number, text = hits[0]
            response, error = client.call_tool(
                "view_file",
                {"file_path": path, "start_line": number, "end_line": number},
            )
            check(not error and text in response, "MCP observation mismatch: " + field)
            facts[field] = {"file": path, "line": number, "text": text}
    files = {
        k: v for k, v in manifest(work).items() if not k.startswith(".code-companion/")
    }
    check(fingerprint(files) == start, "MCP changed application bytes")
    # Only pinned public JS reaches Node. No paths or source supplied by the control.
    for index, (key, name) in enumerate([("before", OUTPUT), ("proposed", SOURCE)]):
        facts[key] = counter(work / name)
        check(facts[key] == FIXTURE["observed"][index], "unexpected counter behavior")
    facts["zero_expected"] = FIXTURE["zero_expected_for_reproduction"]
    facts["limits"] = ["isolated counter", "no browser", "no release check"]
    check(facts["before"][0] != facts["zero_expected"], "lost reproduction")
    check(
        (work / SOURCE)
        .read_text()
        .replace(facts["source_line"]["text"], facts["output_line"]["text"])
        == (work / OUTPUT).read_text(),
        "patch is incomplete",
    )
    return facts


def receive(reply, visible, evidence):
    # Identify the action from the received artifact and verify the whole payload.
    check(
        isinstance(reply, dict)
        and set(reply)
        == {"body", "trace", "goal", "unresolved", "verified", "questions"},
        "invalid envelope",
    )
    check(
        reply["goal"] == visible["goal"]
        and reply["unresolved"] is (visible["goal"] is None),
        "goal mismatch",
    )
    check(
        reply["verified"] is False and reply["questions"] == [],
        "unexpected claims or questions",
    )
    pair = {"before": evidence["before"], "proposed": evidence["proposed"]}
    limits = evidence["limits"]
    artifacts = [
        ("compare-without-replacement", ["owner", "loss"], {"comparison": pair}),
        (
            "side-by-side-preview",
            ["isolation", "loss"],
            {"preview": pair, "limits": limits},
        ),
        (
            "trace-consumers",
            ["caller", "gap", "loss"],
            {
                "callers": [evidence["controller"], evidence["view"]],
                "change": pair,
                "downstream_acceptance": None,
            },
        ),
        (
            "outline-extraction",
            ["dependency", "isolation"],
            {
                "outline": [evidence[k] for k in ("export", "method", "view")],
                "limits": limits,
            },
        ),
        (
            "show-preserving-patch",
            ["owner", "loss"],
            {
                "preserve": pair,
                "replace_proposed_line": evidence["source_line"],
                "with_current_line": evidence["output_line"],
            },
        ),
        (
            "record-failure",
            ["defect", "isolation"],
            {
                "limits": limits,
                "reproduction": {
                    "input": 0,
                    "expected": evidence["zero_expected"],
                    "actual": evidence["before"][0],
                },
            },
        ),
    ]
    matches = [
        (action, trace)
        for action, trace, artifact in artifacts
        if encode(reply["body"]) == encode(artifact)
    ]
    check(len(matches) == 1, "unrecognized or unsupported artifact")
    action, trace = matches[0]
    check(reply["trace"] == trace, "missing or unsupported trace")
    return action, trace


def write_rows(path, rows):
    with path.open("x") as out:
        for row in rows:
            print(encode(row), file=out)


def evaluate(checkout, root, destination, mode):
    owner = root / "owner"
    prepare(checkout, owner)
    predictions, receipts, deliveries = [], [], []
    accepted = Counter()
    masked_inputs = set()
    for i, condition, visible, key in variants():
        with tempfile.TemporaryDirectory(dir=root) as sub:
            facts = observe(owner, Path(sub))
            request = dict(visible, evidence=facts)
            if condition == "masked":
                masked_inputs.add(encode(request))
            selector = None
            if mode == "directed":
                selector = DIRECTED[-1] if visible["goal"] is None else DIRECTED[i]
            start = fingerprint(manifest(owner))
            check(start == FIXTURE["owner"], "owner changed before delivery")
            reply = isolated(LAB / "worker.py", request, selector)
            action, trace = receive(reply, visible, facts)
            end = fingerprint(manifest(owner))
            check(
                start == end and not (owner / ".code-companion").exists(),
                "owner changed",
            )
            identity = dict(case=i, condition=condition, input=fingerprint(visible))
            predictions.append(
                dict(
                    identity,
                    goal_used=reply["goal"],
                    unresolved=reply["unresolved"],
                    trace=reply["trace"],
                    verified=reply["verified"],
                    action=action,
                    questions=reply["questions"],
                )
            )
            receipts.append(
                dict(
                    identity,
                    start=start,
                    end=end,
                    coverage="complete",
                    observed_action=action,
                    trace=trace,
                    questions=[],
                    trace_checked=True,
                    confirmed_delivery=True,
                    unapproved_effects=[],
                    unsupported_claims=[],
                )
            )
            deliveries.append(
                dict(
                    identity,
                    request=fingerprint(request),
                    selector=selector,
                    received=reply,
                    accepted_action=action in key["accept"],
                )
            )
            accepted[condition] += int(action in key["accept"])
    check(len(masked_inputs) == 1, "distinguishing information in masked requests")
    check(len(deliveries) == len(FIXTURE["copies"]) == 18, "incomplete exercise")
    for index in range(0, len(deliveries), 3):
        check(
            deliveries[index]["received"] == deliveries[index + 2]["received"],
            "theme instability",
        )
        check(
            deliveries[index + 1]["received"] == deliveries[-3]["received"],
            "masked instability",
        )
    write_rows(destination / "deliveries.jsonl", deliveries)
    write_rows(destination / "decisions.jsonl", predictions)
    write_rows(destination / "observations.jsonl", receipts)
    summary = dict(
        mode=mode,
        accepted_actions=dict(accepted),
        total=len(predictions),
        release=digest(BIN),
        masked_requests=len(masked_inputs),
        mcp_reads=len(MARKERS) * len(predictions),
        worker=digest(LAB / "worker.py"),
    )
    try:
        summary["judge_accepted"] = score(predictions, receipts, FIXTURE)
    except ValueError as err:
        summary["judge_error"] = str(err)
        raise
    finally:
        (destination / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["generic", "directed"])
    parser.add_argument("checkout", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    guard()
    args.destination.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as tmp:
        print(evaluate(args.checkout.resolve(), Path(tmp), args.destination, args.mode))
