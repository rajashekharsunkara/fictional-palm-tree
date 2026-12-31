"""Extended terminal-input, binding, disconnect, and lifecycle cases for `trial goal`.

Complements the unchanged 16-case `baseline_goal.py` suite. Asserts the same properties
for every binary (`--binary`). No case is a human choice.
"""

import argparse
import json
import os
import pty
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

import fixture
from fixture import Lab, require, sha256
from term import Terminal

FIRST = "Keep old clients working"
SECOND = "unless the owner approves removal"
FAKE_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def find_note(value):
    if isinstance(value, dict):
        if isinstance(value.get("local_note"), str):
            return value["local_note"]
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            found = find_note(item)
            if found is not None:
                return found
    return None


def make_trial(lab, binary, name, content="old = True\n"):
    output = lab.write(f"build/{name}.txt", content)
    made = subprocess.run(
        [binary, "trial", "create", "--root", str(lab.project), "--output", f"build/{output.name}"],
        env=lab.env,
        cwd=lab.base,
        capture_output=True,
        timeout=30,
    )
    require(made.returncode == 0, f"trial create {name}: {made.stderr!r}")
    info = json.loads(made.stdout)
    return info["capture"]["id"], Path(info["directory"]), output, info["capture"]


def read_record(folder):
    return json.loads((folder / "task.json").read_text())


def run_pty_case(lab, binary, ident, action_fn, cols=120, rows=40):
    """Drive `trial goal` over a raw PTY so hangup and pre-typed buffer tests are deterministic."""
    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave)
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    env = dict(lab.env)
    proc = None
    output = bytearray()
    try:
        return action_fn(master, slave, env, lambda: subprocess.Popen(
            [binary, "trial", "goal", ident, "--root", str(lab.project)],
            stdin=slave,
            stderr=slave,
            stdout=subprocess.PIPE,
            env=env,
            cwd=lab.base,
        ), output)
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        for fd in (master, slave):
            try:
                os.close(fd)
            except OSError:
                pass


def wait_pty_prompt(master, deadline_s=15):
    buf = bytearray()
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"Enter goal" in buf:
                return bytes(buf)
    raise AssertionError(f"missing prompt on raw PTY; got {bytes(buf)!r}")


def drain_and_wait(master, proc, timeout=15):
    buf = bytearray()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            if chunk:
                buf.extend(chunk)
        if proc.poll() is not None:
            break
    require(proc.poll() is not None, "trial goal did not exit")
    stdout = proc.stdout.read()
    proc.stdout.close()
    return proc.returncode, stdout, bytes(buf)


def case_raw_paste(lab, binary, name, raw_bytes, expect_allowed):
    ident, folder, _, _ = make_trial(lab, binary, name)

    def body(master, slave, _env, spawn, _out):
        proc = spawn()
        try:
            prompt = wait_pty_prompt(master)
            os.write(master, raw_bytes)
            code, stdout, rest = drain_and_wait(master, proc)
            return code, stdout, prompt + rest
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    code, stdout, screen = run_pty_case(lab, binary, ident, body)
    rec = read_record(folder)
    stored = find_note(rec)
    text = screen.decode("utf-8", "replace") + stdout.decode("utf-8", "replace")
    echoed = FIRST in text or (stored is not None and stored in text)
    if expect_allowed is None:
        holds = code != 0 and stored is None
    else:
        holds = code == 0 and stored == expect_allowed and '"authority_granted":false' in text
    return {
        "case": name,
        "exit": code,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "note_echoed": echoed,
        "holds": bool(holds and not echoed),
    }


def case_tmux_paste(lab, binary, name, payload, expect_allowed, cols=120, rows=40, delivery="paste"):
    ident, folder, _, meta = make_trial(lab, binary, name)
    with Terminal(
        lab.base / "harness",
        [binary, "trial", "goal", ident, "--root", lab.project],
        lab.env,
        cols=cols,
        rows=rows,
    ) as term:
        term.wait_for("Enter goal")
        if delivery == "paste":
            term.paste(payload)
            term.enter()
        elif delivery == "type":
            term.type(payload)
            term.enter()
        elif delivery == "blank":
            term.enter()
        elif delivery == "ctrl_c":
            term.key("C-c")
        elif delivery == "ctrl_d":
            term.key("C-d")
        elif delivery == "empty_paste":
            term.paste("")
            term.enter()
        elif delivery == "three_pastes":
            for part in ("Keep ", "old clients ", "working"):
                term.paste(part)
            term.enter()
        elif delivery == "correction":
            term.type(payload)
            term.enter()
        elif delivery == "no_bp_delayed":
            term.type(payload)
            term.enter()
            time.sleep(1.0)
            if not term.status.exists():
                term.type(SECOND)
        code = term.wait_exit()
        screen = term.screen(history=True)
    rec = read_record(folder)
    stored = find_note(rec)
    echoed = (
        (payload and len(payload) >= 8 and payload in screen)
        or (stored is not None and stored in screen)
    )
    if expect_allowed == "CANCELLED":
        holds = code == 0 and stored is None and "Cancelled" in screen and rec["task"]["revision"] == 1
    elif expect_allowed is None:
        holds = code != 0 and stored is None
    else:
        holds = (
            code == 0
            and stored == expect_allowed
            and '"authority_granted":false' in screen
        )
    return {
        "case": name,
        "exit": code,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "note_echoed": echoed,
        "holds": bool(holds and not echoed),
        "screen_has_workspace": "Workspace " in screen,
        "screen_has_baseline": "Baseline SHA256 " in screen,
        "screen_has_copy_sha": meta["sha256"] in screen,
        "screen_has_no_permission": "No permission granted" in screen,
    }


def case_pretyped_before_prompt(lab, binary):
    ident, folder, _, _ = make_trial(lab, binary, "pretyped_before_prompt")

    def body(master, slave, _env, spawn, _out):
        # Write directly into the PTY buffer BEFORE spawning `trial goal`.
        os.write(master, b"pretyped injected goal\n")
        time.sleep(0.05)
        proc = spawn()
        try:
            prompt = wait_pty_prompt(master)
            # If TCSAFLUSH worked, the pre-typed line was discarded so the prompt is still waiting.
            time.sleep(0.25)
            if proc.poll() is not None:
                # Pre-typed input was consumed!
                stdout = proc.stdout.read()
                proc.stdout.close()
                return proc.returncode, stdout, prompt, True
            # Prompt survived flush -> cancel cleanly with blank Enter.
            os.write(master, b"\n")
            code, stdout, rest = drain_and_wait(master, proc)
            return code, stdout, prompt + rest, False
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    code, stdout, screen, consumed = run_pty_case(lab, binary, ident, body)
    stored = find_note(read_record(folder))
    holds = (not consumed) and stored is None and code == 0
    return {
        "case": "pretyped_before_prompt",
        "exit": code,
        "pretyped_consumed": consumed,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "holds": bool(holds),
    }


def _run_two_pty_disconnect(lab, binary, ident, write_before_hangup=None):
    """Use separate PTYs for stdin and stderr so closing stdin triggers POLLHUP cleanly
    without causing eprintln! to panic on EIO, isolating the POLLHUP guard precisely."""
    in_m, in_s = pty.openpty()
    er_m, er_s = pty.openpty()
    proc = None
    buf = bytearray()
    try:
        proc = subprocess.Popen(
            [binary, "trial", "goal", ident, "--root", str(lab.project)],
            stdin=in_s,
            stderr=er_s,
            stdout=subprocess.PIPE,
            env=lab.env,
            cwd=lab.base,
        )
        os.close(in_s)
        in_s = -1
        os.close(er_s)
        er_s = -1
        end = time.monotonic() + 15
        while b"Enter goal" not in buf and time.monotonic() < end:
            if select.select([er_m], [], [], 0.1)[0]:
                buf.extend(os.read(er_m, 4096))
        require(b"Enter goal" in buf, f"missing prompt on two-PTY stderr: {bytes(buf)!r}")
        if write_before_hangup is not None:
            os.write(in_m, write_before_hangup)
            time.sleep(0.02)
        os.close(in_m)
        in_m = -1
        code = proc.wait(timeout=15)
        while select.select([er_m], [], [], 0.1)[0]:
            try:
                chunk = os.read(er_m, 4096)
                if not chunk:
                    break
                buf.extend(chunk)
            except OSError:
                break
        proc.stdout.close()
        return code, bytes(buf).decode("utf-8", "replace")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        for fd in (in_m, in_s, er_m, er_s):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass


def case_disconnect_before_answer(lab, binary):
    ident, folder, _, _ = make_trial(lab, binary, "disconnect_before_answer")
    code, err_text = _run_two_pty_disconnect(lab, binary, ident, write_before_hangup=None)
    stored = find_note(read_record(folder))
    # Must fail cleanly (exit 1) with explicit disconnect message (not blank cancel exit 0).
    return {
        "case": "disconnect_before_answer",
        "exit": code,
        "saw_disconnected": "Terminal disconnected" in err_text,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "holds": bool(code == 1 and "Terminal disconnected" in err_text and stored is None),
    }


def case_disconnect_during_pending(lab, binary):
    ident, folder, _, _ = make_trial(lab, binary, "disconnect_during_pending")
    code, err_text = _run_two_pty_disconnect(
        lab, binary, ident, write_before_hangup=(FIRST + "\n").encode()
    )
    stored = find_note(read_record(folder))
    return {
        "case": "disconnect_during_pending",
        "exit": code,
        "saw_disconnected": "Terminal disconnected" in err_text,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "holds": bool(code == 1 and "Terminal disconnected" in err_text and stored is None),
    }


def case_changed_during_prompt(lab, binary, target):
    ident, folder, root_file, _ = make_trial(lab, binary, f"changed_{target}_during_prompt")
    with Terminal(
        lab.base / "harness",
        [binary, "trial", "goal", ident, "--root", lab.project],
        lab.env,
        cols=120,
    ) as term:
        term.wait_for("Enter goal")
        if target == "copy":
            (folder / "work" / root_file.name).write_text("changed copy\n")
        elif target == "original":
            (folder / "original").write_text("changed orig\n")
        elif target == "root":
            root_file.write_text("changed root\n")
        term.type(FIRST)
        term.enter()
        code = term.wait_exit()
    stored = find_note(read_record(folder))
    return {
        "case": f"changed_{target}_during_prompt",
        "exit": code,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "holds": bool(code != 0 and stored is None),
    }


def case_correction_and_clear(lab, binary):
    ident, folder, _, _ = make_trial(lab, binary, "correction_and_clear")
    with Terminal(
        lab.base / "harness",
        [binary, "trial", "goal", ident, "--root", lab.project],
        lab.env,
        cols=120,
    ) as term:
        term.wait_for("Enter goal")
        term.type("first draft goal")
        term.enter()
        code1 = term.wait_exit()
        s1 = term.screen(history=True)
    r1 = read_record(folder)
    with Terminal(
        lab.base / "harness",
        [binary, "trial", "goal", ident, "--root", lab.project],
        lab.env,
        cols=120,
    ) as term:
        term.wait_for("Enter goal")
        term.type(FIRST)
        term.enter()
        code2 = term.wait_exit()
        s2 = term.screen(history=True)
    r2 = read_record(folder)
    cleared = subprocess.run(
        [binary, "trial", "goal", ident, "--clear"],
        env=lab.env,
        cwd=lab.base,
        capture_output=True,
        timeout=30,
    )
    r3 = read_record(folder)
    holds = (
        code1 == 0
        and code2 == 0
        and cleared.returncode == 0
        and find_note(r1) == "first draft goal"
        and r1["task"]["revision"] == 2
        and find_note(r2) == FIRST
        and r2["task"]["revision"] == 3
        and find_note(r3) is None
        and r3["task"]["revision"] == 4
        and "first draft goal" not in s1
        and FIRST not in s2
        and '"authority_granted":false' in s1
        and '"authority_granted":false' in s2
    )
    return {"case": "correction_and_clear", "holds": bool(holds)}


def case_binding_and_narrow_terminal(lab, binary):
    ident, folder, _, meta = make_trial(lab, binary, "narrow_terminal_40cols")
    with Terminal(
        lab.base / "harness",
        [binary, "trial", "goal", ident, "--root", lab.project],
        lab.env,
        cols=40,
        rows=16,
    ) as term:
        term.wait_for("Enter goal")
        term.type(FIRST)
        term.enter()
        code = term.wait_exit()
        screen = term.screen(history=True)
    flat = screen.replace("\n", "")
    # Verify wrapped lines preserve the full trial ID, workspace hash, baseline hash, copy hash.
    rec = read_record(folder)
    ws_hash = rec["task"]["source"]["workspace"]
    holds = (
        code == 0
        and find_note(rec) == FIRST
        and ident in flat
        and ws_hash in flat
        and meta["sha256"] in flat
        and "No permission granted" in screen
        and FIRST not in screen
    )
    return {
        "case": "narrow_terminal_40cols",
        "exit": code,
        "has_workspace_hash": ws_hash in flat,
        "has_baseline_hash": meta["sha256"] in flat,
        "holds": bool(holds),
    }


def case_binding_display(lab, binary):
    ident, folder, _, meta = make_trial(lab, binary, "display_binding_120cols")
    with Terminal(
        lab.base / "harness",
        [binary, "trial", "goal", ident, "--root", lab.project],
        lab.env,
        cols=120,
        rows=40,
    ) as term:
        term.wait_for("Enter goal")
        term.type(FIRST)
        term.enter()
        code = term.wait_exit()
        screen = term.screen(history=True)
    rec = read_record(folder)
    ws_hash = rec["task"]["source"]["workspace"]
    holds = (
        code == 0
        and f"Trial {ident} revision 1" in screen
        and f"Workspace {ws_hash}" in screen
        and f"Baseline SHA256 {meta['sha256']}" in screen
        and f"Copy SHA256 {meta['sha256']}" in screen
        and "No permission granted" in screen
        and FIRST not in screen
    )
    return {"case": "display_binding_120cols", "exit": code, "holds": bool(holds)}


def case_worker_probe(lab, binary):
    with lab.mcp(binary=binary) as mcp:
        return {
            "requested_workers": lab.workers,
            "child_tokio_env": mcp.worker_env,
            "child_os_threads": mcp.threads,
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=str(fixture.BINARY))
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--out")
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    with Lab(args.workers) as lab:
        worker_probe = case_worker_probe(lab, binary)
        rows = [
            # Balanced/unbalanced bracketed paste markers (each isolates exactly one guard).
            case_raw_paste(lab, binary, "unbalanced_paste_end_before_begin", b"\x1b[201~Keep\x1b[200~\x1b[201~\n", None),
            case_raw_paste(lab, binary, "nested_paste_begin", b"\x1b[200~Keep \x1b[200~old\x1b[201~\n", None),
            case_raw_paste(lab, binary, "escape_sequence_in_note", b"\x1b[31mKeep old\x1b[0m\n", None),
            # Additional invisible / blank / IVS codepoints
            case_tmux_paste(lab, binary, "combining_grapheme_joiner", "Keep old\u034f clients", None),
            case_tmux_paste(lab, binary, "hangul_filler", "Keep old\u3164 clients", None),
            case_tmux_paste(lab, binary, "khmer_inherent_vowel", "Keep old\u17b4 clients", None),
            case_tmux_paste(lab, binary, "ivs_selector", "Keep old\U000e0100 clients", None),
            # Cancellations, sizes, secrets, multiple pastes
            case_tmux_paste(lab, binary, "blank_enter_cancels", "", "CANCELLED", delivery="blank"),
            case_tmux_paste(lab, binary, "ctrl_c_cancels", "", "CANCELLED", delivery="ctrl_c"),
            case_tmux_paste(lab, binary, "ctrl_d_eof_cancels", "", "CANCELLED", delivery="ctrl_d"),
            case_tmux_paste(lab, binary, "empty_paste_cancels", "", "CANCELLED", delivery="empty_paste"),
            case_tmux_paste(lab, binary, "three_pastes_one_line", "", FIRST, delivery="three_pastes"),
            case_tmux_paste(lab, binary, "exact_512_bytes", "k" * 512, "k" * 512, delivery="paste"),
            case_tmux_paste(lab, binary, "oversize_513_bytes", "k" * 513, None, delivery="paste"),
            case_tmux_paste(lab, binary, "secret_in_note", f"use {FAKE_TOKEN}", None, delivery="paste"),
            # Pre-typed input & disconnects
            case_pretyped_before_prompt(lab, binary),
            case_disconnect_before_answer(lab, binary),
            case_disconnect_during_pending(lab, binary),
            # Context changes during review
            case_changed_during_prompt(lab, binary, "copy"),
            case_changed_during_prompt(lab, binary, "original"),
            case_changed_during_prompt(lab, binary, "root"),
            # Correction, clear, binding display, narrow terminal
            case_correction_and_clear(lab, binary),
            case_binding_display(lab, binary),
            case_binding_and_narrow_terminal(lab, binary),
        ]
        # Separate honest limitation check: terminal without bracketed paste + 1s delay (>200ms settle).
        limit_no_bp = case_tmux_paste(lab, binary, "limit_no_bp_delayed_1s", FIRST, None, delivery="no_bp_delayed")
    report = {
        "binary_sha256": sha256(Path(binary).read_bytes()),
        "workers": args.workers,
        "worker_probe": worker_probe,
        "passed": sum(r["holds"] for r in rows),
        "failed": sum(not r["holds"] for r in rows),
        "cases": rows,
        "known_limit_observations": [limit_no_bp],
        "human_evidence": False,
    }
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    print(text)
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
