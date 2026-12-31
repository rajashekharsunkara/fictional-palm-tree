"""Linux measurement driver. Only creates disposable projects. No inference or training."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "code-companion-rs/scripts"))
from e2e_smoke import StdioMcpClient, init_sample_repo, run_git

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORK = ROOT / "code-companion-rs"
LIMITS = json.loads((HERE / "limits.json").read_text())
BIN = WORK / "target/release/code-companion"


def check(value, reason):
    if not value:
        raise ValueError(reason)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def disk(root):
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file() and not p.is_symlink())


def cpu():
    import resource

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def expect_rerun(result, outcome):
    report = json.loads(result.stdout)
    rows = [r for r in report["reruns"] if r["tool"] == "pytest"]
    check(len(rows) == 1, "expected exactly one pytest record")
    row = rows[0]
    success = outcome == "passed"
    check(result.returncode == (0 if success else 1) and report["passed"] is success, "verify exit")
    check(row["status"] == outcome and row["passed"] is success, "pytest classification")
    code, evidence = {
        "passed": (0, "1 passed"),
        "failed": (1, "test_add"),
        "blocked": (None, "sandbox unavailable"),
    }[outcome]
    check(row["exit_code"] == code and evidence in row["summary"], "pytest execution evidence")
    if success:
        check(re.fullmatch(r"1 passed(?: in [0-9.]+s)?", row["summary"].strip()), "unexpected pytest counts")
    return outcome


def expect_refusal(text, error, forbidden=None):
    check(error and "Security Block" in text, "expected explicit refusal")
    if forbidden:
        check(forbidden not in text, "unexpected result on refusal")


def make_project(root, size):
    ws = root / "project"
    ws.mkdir()
    init_sample_repo(ws)
    count = LIMITS["sizes"][size]["files"]
    for i in range(count - 4):
        p = ws / f"part{i // 32}" / f"sample{i}.txt"
        p.parent.mkdir(exist_ok=True)
        p.write_bytes((f"source {i:05d} ".encode() * 400)[:4095] + b"\n")
    run_git(ws, ["add", "."])
    run_git(ws, ["commit", "-qm", "fixture"])
    app = ws / "app.py"
    app.write_bytes(app.read_bytes() + b"\n# existing local edit\n")
    files = run_git(ws, ["ls-files"]).splitlines()
    check(len(files) == count, "wrong corpus size")
    return ws, {f: digest(ws / f) for f in files}


def exercise(root, size, restricted, result):
    import resource

    ws, original = make_project(root, size)
    env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG", "USER") if k in os.environ}
    env["CODE_COMPANION_CONFIG_DIR"] = str(root / "config")
    app = ws / "app.py"
    before = app.read_bytes()
    result["input_bytes"] = sum((ws / f).stat().st_size for f in original)
    result["manifest"] = hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest()
    base_disk = disk(root)
    client = None
    initial_cpu = cpu()
    try:
        for phase in ("cold", "warm"):
            data = result[phase] = {"ms": {}, "evidence": {}}
            facts = data["evidence"]
            start = time.monotonic_ns()

            def measure(name, fn, *args):
                result["step"] = phase + "." + name
                t = time.monotonic_ns()
                try:
                    return fn(*args)
                finally:
                    data["ms"][name] = round((time.monotonic_ns() - t) / 1e6, 3)

            def cli(name, *args):
                return measure(
                    name,
                    lambda: subprocess.run(
                        [BIN, *args, "--root", ws],
                        cwd=ws,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=120,
                        stdin=subprocess.DEVNULL,
                    ),
                )

            doc = cli("doctor", "doctor")
            status = "clean-room unavailable" if restricted else "clean-room bwrap available"
            check(doc.returncode == 0 and status in doc.stdout, "doctor readiness")
            sid = ["--session-id", "stage0-" + phase]
            hook = cli("start", "hook", "session-start", *sid)
            check(
                hook.returncode == 0 and "Recorded session-start baseline commit" in hook.stderr,
                "session start",
            )
            if client is None:
                client = measure("initialize", StdioMcpClient, BIN, ws, env)
            tools = measure("list", client.list_tools)
            check(len(tools) == 24, "tool count")
            text, err = measure("read", client.call_tool, "view_file", {"file_path": "app.py"})
            check(not err and "existing local edit" in text, "read local work")
            text, err = measure("refusal", client.call_tool, "view_file", {"file_path": ".git/config"})
            expect_refusal(text, err, "[core]")
            text, err = measure("command", client.call_tool, "run_command", {"command": "echo stage0_ping"})
            if restricted:
                expect_refusal(text, err, "stage0_ping")
            else:
                check(not err and "Exit Code: 0" in text and "stage0_ping" in text, "command output")
            facts["command"] = "blocked" if restricted else "executed"
            text, err = measure(
                "edit",
                client.call_tool,
                "replace_content",
                {"file_path": "app.py", "target_content": "a + b", "replacement_content": "a - b"},
            )
            check(app.read_bytes() == before.replace(b"a + b", b"a - b"), "edit effect")
            facts["edit_is_error"] = err
            check(not err, "edit reported error after effect")
            facts["edit_lint_blocked"] = "Security Block" in text
            check(facts["edit_lint_blocked"] == restricted, "lint availability")
            opts = ["verify", "--format", "json"]
            static = cli("static", *opts)
            report = json.loads(static.stdout)
            facts["static_passed"] = report["passed"]
            check(
                not report["reruns"] and static.returncode == 0 and report["passed"] is True,
                "static comparison",
            )
            facts["bad"] = expect_rerun(
                cli("verify_bad", *opts, "--run-tests"), "blocked" if restricted else "failed"
            )
            stop = cli("stop_bad", "hook", "run-stop", *sid)
            check(stop.returncode == 2 and "Verification passed" not in stop.stdout + stop.stderr, "bad stop")
            text, err = measure("undo", client.call_tool, "undo_last_edit", {"file_path": "app.py"})
            check(not err and app.read_bytes() == before, "undo lost local bytes")
            facts["restored"] = expect_rerun(
                cli("verify_restored", *opts, "--run-tests"), "blocked" if restricted else "passed"
            )
            stop = cli("stop_restored", "hook", "run-stop", *sid)
            facts["stop"] = stop.returncode
            check(
                stop.returncode == (2 if restricted else 0)
                and ("Verification passed" in stop.stdout + stop.stderr) == (not restricted),
                "restored stop",
            )
            data["ms"]["total"] = round((time.monotonic_ns() - start) / 1e6, 3)
            result["step"] = phase + ".preservation"
            check(original == {f: digest(ws / f) for f in original}, "tracked work changed")
            data["retained_bytes"] = disk(root) - base_disk
    finally:
        if client is not None:
            client.close()
        result["child_cpu_ms"] = round((cpu() - initial_cpu) * 1000, 3)
        result["max_child_kib"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    result.pop("step")


def worker(size, restricted):
    result = {"size": size, "restricted": restricted}
    try:
        with tempfile.TemporaryDirectory(prefix="stage0-", dir="/tmp") as tmp:
            exercise(Path(tmp), size, restricted, result)
    except (Exception, SystemExit) as exc:
        traceback.print_exc()
        result["error"] = type(exc).__name__
    print(json.dumps(result))
    return int("error" in result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", choices=LIMITS["sizes"])
    parser.add_argument("--restricted", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.worker:
        return worker(args.worker, args.restricted)
    check(args.output, "choose a new --output file")
    sizes = ["small"] if args.restricted else list(LIMITS["sizes"])
    rounds = 1 if args.restricted else LIMITS["pairs_per_size"]
    warmups = 0 if args.restricted else LIMITS["warmups_per_size"]
    binary = digest(BIN)
    failures = 0
    with args.output.open("x") as out:
        for i in range(-warmups, rounds):
            for size in sizes:
                cmd = [sys.executable, "-B", __file__, "--worker", size]
                if args.restricted:
                    cmd.append("--restricted")
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, text=True)
                try:
                    row = json.loads(proc.stdout)
                except ValueError:
                    row = {"size": size, "restricted": args.restricted, "error": "lost-worker"}
                if proc.returncode or digest(BIN) != binary:
                    row.setdefault("error", "worker-exit-or-build-changed")
                failures += int("error" in row)
                print(
                    json.dumps(dict(row, index=i, binary=binary), separators=(",", ":")), file=out, flush=True
                )
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(main())
