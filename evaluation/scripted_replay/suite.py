"""24-case individual (non-fail-fast) verification suite for Stage 1 scripted replay.

Covers PRODUCT_PLAN.md §5.2 lines 451-457 and §5.3 line 499:
- Group `provenance` (5 cases): rejects model-reported transcripts, forged observed MACs,
  tampered stderr/stdout records, and incomplete records missing terminal events.
- Group `click_events` (8 cases): verifies MCP `run_command` remains stdin-closed while
  distinct `replay` succeeds; reproduces the Click piped-input vs premature-EOF `StopIteration`
  false success vs clean `Aborted!` baseline; verifies upstream fix across 3 reset repeats;
  multi-step Click interactive prompts; mid-stream `SIGTERM` interrupt; timeout + process-group
  kill; and repeat-disagreement retention ("a later success cannot erase an earlier failure").
- Group `isolation` (3 cases): verifies original project bytes and `.git` index/HEAD stay
  untouched across mutating replays; repeat clean-slate reset; and disposable staging cleanup.
- Group `security_bounds` (8 cases): rejects secrets in input fixtures; redacts secrets in
  output + flags comparison; `.env` decoy masking + canary tripwire without copying real secret
  bytes; default `--unshare-net` host loopback isolation; `bwrap` outside-path read blocking;
  fail-closed clean-room refusal; fixture step/byte/timeout bounds; shell operator and untrusted
  workspace binary refusal.

All disposable fixtures run under `/var/tmp` outside any ancestor `.git` marker and clean up
on exit. Every case executes individually (never fail-fast). Supports deterministic parity at
`TRIAL_TEST_WORKERS=1` and `TRIAL_TEST_WORKERS=4`.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RELEASE_BINARY = REPO / "code-companion-rs/target/release/code-companion"

# ---------------------------------------------------------------------------
# Click application fixtures (exercising real installed `click`)
# ---------------------------------------------------------------------------

CLICK_BASELINE_APP = """\
import click

@click.command()
@click.option("--name", prompt="Name")
def cli(name):
    click.echo(f"Hello {name}!")

if __name__ == "__main__":
    cli()
"""

# Reproduces PROJECT_RECORD.md line 713:
# Restores piped input (`alice\\n` -> `Hello alice!`, exit 0) AND exits 1 on EOF,
# but replaces normal Click `Abort` (`Aborted!`) with an unhandled `StopIteration`.
CLICK_FAULTY_PROPOSAL_APP = """\
import sys
import click

def _broken_piped_prompt(prompt_text):
    sys.stdout.write(prompt_text)
    sys.stdout.flush()
    return next(sys.stdin).rstrip("\\r\\n")

click.termui.visible_prompt_func = _broken_piped_prompt

@click.command()
@click.option("--name", prompt="Name")
def cli(name):
    click.echo(f"Hello {name}!")

if __name__ == "__main__":
    cli()
"""

# Upstream-style fix: reads piped input safely AND converts EOF/StopIteration into EOFError
# so Click raises normal `Abort` (`Aborted!`, exit 1).
CLICK_FIXED_UPSTREAM_APP = """\
import sys
import click

def _fixed_piped_prompt(prompt_text):
    sys.stdout.write(prompt_text)
    sys.stdout.flush()
    try:
        line = next(sys.stdin)
    except StopIteration:
        raise EOFError() from None
    return line.rstrip("\\r\\n")

click.termui.visible_prompt_func = _fixed_piped_prompt

@click.command()
@click.option("--name", prompt="Name")
def cli(name):
    click.echo(f"Hello {name}!")

if __name__ == "__main__":
    cli()
"""

CLICK_MULTISTEP_APP = """\
import click

@click.command()
def cli():
    name = click.prompt("Name")
    role = click.prompt("Role")
    if click.confirm("Proceed?", default=False):
        click.echo(f"OK {name} {role}")
    else:
        click.echo("DECLINED")

if __name__ == "__main__":
    cli()
"""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_all_bytes(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink():
                out[p.relative_to(root).as_posix()] = f"symlink:{os.readlink(p)}"
            else:
                out[p.relative_to(root).as_posix()] = sha256_file(p)
    return out


def normalize_binary_label(bin_path: Path, label: str | None = None) -> str:
    if label:
        return label
    try:
        return bin_path.resolve().relative_to(REPO.resolve()).as_posix()
    except ValueError:
        return f"<disposable:{bin_path.name}>"


def sanitize_error(msg: str) -> str:
    home = str(Path.home())
    if home and home in msg:
        msg = msg.replace(home, "<HOME>")
    repo_str = str(REPO.resolve())
    if repo_str in msg:
        msg = msg.replace(repo_str, "<REPO>")
    return msg


def make_env(cfg_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["CODE_COMPANION_CONFIG_DIR"] = str(cfg_dir)
    # Remove any ambient forced-failure overrides unless explicitly passed in `extra`.
    env.pop("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", None)
    env.pop("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", None)
    if extra:
        env.update(extra)
    return env


def write_fixture(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, indent=2))
    return path


def run_cli(
    binary: Path,
    args: list[str],
    cfg_dir: Path,
    extra_env: dict[str, str] | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(binary), *args],
        env=make_env(cfg_dir, extra_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def parse_json_stdout(proc: subprocess.CompletedProcess[str], context: str) -> dict:
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"{context}: expected JSON stdout (rc={proc.returncode}); stderr={proc.stderr.strip()[:240]!r}"
        ) from exc


class McpStdioClient:
    """Minimal JSON-RPC stdio client for exercising real MCP `run_command` and `tools/list`."""

    def __init__(self, binary: Path, workspace: Path, cfg_dir: Path, extra_args: list[str] | None = None):
        cmd = [
            str(binary),
            "--root",
            str(workspace),
            "--profile",
            "full",
            "--allow-interpreters",
            *(extra_args or []),
        ]
        self.proc = subprocess.Popen(
            cmd,
            env=make_env(cfg_dir),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._id = 0

    def _send(self, msg: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def _recv_id(self, expected_id: int, timeout: float = 15.0) -> dict:
        assert self.proc.stdout is not None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise AssertionError(f"MCP server closed stdout early: {err[:300]}")
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get("id") == expected_id:
                return obj
        raise AssertionError(f"Timed out waiting for MCP response id={expected_id}")

    def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        req_id = self._id
        payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        return self._recv_id(req_id)

    def notify(self, method: str, params: dict | None = None) -> None:
        payload: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def initialize(self) -> None:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "scripted-replay-suite", "version": "1.0"},
            },
        )
        assert "result" in resp, f"MCP initialize failed: {resp}"
        self.notify("notifications/initialized")

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def __enter__(self) -> "McpStdioClient":
        self.initialize()
        return self

    def __exit__(self, *_args) -> None:
        self.close()


def init_git_repo(ws: Path) -> None:
    env = dict(
        os.environ,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_TERMINAL_PROMPT="0",
    )
    subprocess.run(["git", "init", "-q"], cwd=ws, env=env, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=ws, env=env, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=ws, env=env, check=True)


def run_release_mcp_probe(binary: Path) -> dict:
    """Directly demonstrates the Round 42 MCP `run_command` + CLI replay gaps live."""
    with tempfile.TemporaryDirectory(prefix="cc-sr-probe-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)
        (ws / "mutate.py").write_text("from pathlib import Path\nPath('mutated.txt').write_text('live!')\nprint('MUTATED')\n")

        replay_help = run_cli(binary, ["replay", "--help"], cfg)
        with McpStdioClient(binary, ws, cfg) as client:
            tools_resp = client.request("tools/list")
            tools = tools_resp["result"]["tools"]
            run_cmd_tool = next(t for t in tools if t["name"] == "run_command")
            run_cmd_props = sorted(run_cmd_tool["inputSchema"].get("properties", {}).keys())

            click_resp = client.request(
                "tools/call",
                {"name": "run_command", "arguments": {"command": "python3 click_app.py"}},
            )
            click_text = "\n".join(c.get("text", "") for c in click_resp["result"]["content"])

            mut_resp = client.request(
                "tools/call",
                {"name": "run_command", "arguments": {"command": "python3 mutate.py"}},
            )
            mut_text = "\n".join(c.get("text", "") for c in mut_resp["result"]["content"])

        return {
            "tool_count": len(tools),
            "run_command_properties": run_cmd_props,
            "run_command_lacks_transcript_param": "stdin" not in run_cmd_props and "transcript" not in run_cmd_props,
            "run_command_click_closed_stdin_aborted": "Exit Code: 1" in click_text and "Aborted!" in click_text,
            "run_command_mutated_live_root": (ws / "mutated.txt").is_file() and "MUTATED" in mut_text,
            "replay_subcommand_available": replay_help.returncode == 0,
        }


# ---------------------------------------------------------------------------
# Group 1: provenance (5 cases -> targeted exclusively by `no-provenance-guard`)
# ---------------------------------------------------------------------------


def case_prov_reject_model_reported_verify(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-prov1-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "eof", "steps": [{"kind": "eof"}]})
        # Run once to initialize runner key and get schema structure.
        p_base = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters"], cfg)
        base_rec = parse_json_stdout(p_base, "baseline run")

        claimed = json.loads(json.dumps(base_rec))
        claimed["provenance"]["kind"] = "model_reported"
        claimed["provenance"]["observed_by_runner"] = False
        claimed["provenance"]["executed"] = False
        claimed["provenance"]["model_reported"] = True
        claimed_path = base / "claimed.json"
        claimed_path.write_text(json.dumps(claimed))

        v = run_cli(binary, ["replay", "verify", "--record", str(claimed_path)], cfg)
        verdict = parse_json_stdout(v, "verify model claim")
        assert v.returncode == 2, f"expected rc=2 for model-reported transcript, got {v.returncode}"
        assert verdict["valid"] is False, f"expected valid=False, got {verdict}"
        assert verdict["classification"] == "rejected_model_claim", f"unexpected classification: {verdict}"
        return {"rc": v.returncode, "classification": verdict["classification"]}


def case_prov_reject_model_reported_compare(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-prov2-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "eof", "steps": [{"kind": "eof"}]})
        base_out = base / "baseline.json"
        p_base = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(base_out)], cfg)
        assert p_base.returncode == 0, f"baseline run failed: {p_base.stderr}"

        # Free-form model-reported transcript claiming identical Click abort result.
        claimed_path = base / "model_claimed.json"
        claimed_path.write_text(json.dumps({
            "provenance": {"kind": "model_reported", "model_reported": True, "observed_by_runner": False},
            "exit_code": 1,
            "stdout": "Name: ",
            "stderr": "Aborted!\n",
            "note": "Model claims it ran click_app.py and observed normal Abort.",
        }))

        cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(base_out), "--candidate", str(claimed_path)], cfg)
        rep = parse_json_stdout(cmp_proc, "compare model claim")
        assert cmp_proc.returncode == 2, f"expected rc=2 rejecting model claim in compare, got {cmp_proc.returncode}"
        assert rep["matched"] is False, f"model claim must never match: {rep}"
        assert rep["verdict"] == "rejected_provenance", f"unexpected verdict: {rep}"
        assert rep["candidate_provenance"]["classification"] == "rejected_model_claim", f"unexpected candidate provenance: {rep}"
        return {"rc": cmp_proc.returncode, "verdict": rep["verdict"]}


def case_prov_reject_forged_observed_mac(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-prov3-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "eof", "steps": [{"kind": "eof"}]})
        base_out = base / "baseline.json"
        p_base = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(base_out)], cfg)
        base_rec = parse_json_stdout(p_base, "baseline run")

        forged = json.loads(json.dumps(base_rec))
        forged["provenance"]["attestation_mac"] = "deadbeef" * 8
        forged_path = base / "forged.json"
        forged_path.write_text(json.dumps(forged))

        v = run_cli(binary, ["replay", "verify", "--record", str(forged_path)], cfg)
        verdict = parse_json_stdout(v, "verify forged MAC")
        assert v.returncode == 2 and verdict["valid"] is False, f"forged MAC accepted: rc={v.returncode}, {verdict}"
        assert verdict["classification"] == "rejected_unattested_record", f"unexpected classification: {verdict}"

        cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(base_out), "--candidate", str(forged_path)], cfg)
        rep = parse_json_stdout(cmp_proc, "compare forged MAC")
        assert cmp_proc.returncode == 2 and rep["verdict"] == "rejected_provenance", f"compare accepted forged MAC: {rep}"
        return {"verify_rc": v.returncode, "compare_rc": cmp_proc.returncode}


def case_prov_reject_tampered_stderr_record(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-prov4-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws_good = base / "ws_good"
        ws_bad = base / "ws_bad"
        ws_good.mkdir()
        ws_bad.mkdir()
        (ws_good / "click_app.py").write_text(CLICK_BASELINE_APP)
        (ws_bad / "click_app.py").write_text(CLICK_FAULTY_PROPOSAL_APP)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "eof", "steps": [{"kind": "eof"}]})

        base_out = base / "baseline.json"
        bad_out = base / "bad.json"
        assert run_cli(binary, ["replay", "run", "--root", str(ws_good), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(base_out)], cfg).returncode == 0
        assert run_cli(binary, ["replay", "run", "--root", str(ws_bad), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(bad_out)], cfg).returncode == 0

        # Tamper with genuine StopIteration record to disguise it as clean `Aborted!`.
        tampered = json.loads(bad_out.read_text())
        tampered["attempts"][0]["outcome"]["stderr"] = "Aborted!\n"
        tampered["attempts"][0]["outcome"]["stderr_sha256"] = hashlib.sha256(b"Aborted!\n").hexdigest()
        tampered["attempts"][0]["outcome"]["detected_exception"] = "click_abort"
        tampered_path = base / "tampered.json"
        tampered_path.write_text(json.dumps(tampered))

        v = run_cli(binary, ["replay", "verify", "--record", str(tampered_path)], cfg)
        verdict = parse_json_stdout(v, "verify tampered stderr")
        assert v.returncode == 2 and verdict["valid"] is False, f"tampered record accepted: {verdict}"
        assert verdict["classification"] == "rejected_tampered_record", f"unexpected classification: {verdict}"

        cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(base_out), "--candidate", str(tampered_path)], cfg)
        rep = parse_json_stdout(cmp_proc, "compare tampered stderr")
        assert cmp_proc.returncode == 2 and rep["verdict"] == "rejected_provenance", f"compare accepted tampered record: {rep}"
        return {"verify_classification": verdict["classification"], "compare_verdict": rep["verdict"]}


def case_prov_reject_incomplete_missing_terminal(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-prov5-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)
        fix = write_fixture(base / "inp.json", {"schema": 1, "name": "inp", "steps": [{"kind": "stdin_chunk", "data": "alice\n"}, {"kind": "eof"}]})
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters"], cfg)
        rec = parse_json_stdout(p, "baseline run")

        # Remove all terminal events (exit/interrupted/timeout).
        rec["attempts"][0]["events"] = [
            ev for ev in rec["attempts"][0]["events"] if ev["kind"] not in ("exit", "interrupted", "timeout")
        ]
        inc_path = base / "incomplete.json"
        inc_path.write_text(json.dumps(rec))

        v = run_cli(binary, ["replay", "verify", "--record", str(inc_path)], cfg)
        verdict = parse_json_stdout(v, "verify incomplete")
        assert v.returncode == 2 and verdict["valid"] is False, f"incomplete record accepted: {verdict}"
        assert verdict["classification"] == "rejected_incomplete_events", f"unexpected classification: {verdict}"
        return {"classification": verdict["classification"]}


# ---------------------------------------------------------------------------
# Group 2: click_events (8 cases -> targeted exclusively by `no-event-recording`)
# ---------------------------------------------------------------------------


def case_click_run_command_closed_stdin_vs_replay(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev1-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)

        # 1. Confirm MCP `run_command` is NOT weakened: 24 tools intact, no transcript arg, stdin closed.
        with McpStdioClient(binary, ws, cfg) as client:
            tools = client.request("tools/list")["result"]["tools"]
            assert len(tools) == 24, f"expected 24 MCP tools intact, got {len(tools)}"
            rc_tool = next(t for t in tools if t["name"] == "run_command")
            props = sorted(rc_tool["inputSchema"].get("properties", {}).keys())
            assert props == ["command", "cwd"], f"run_command schema unexpectedly altered: {props}"
            resp = client.request(
                "tools/call",
                {"name": "run_command", "arguments": {"command": "python3 click_app.py"}},
            )
            txt = "\n".join(c.get("text", "") for c in resp["result"]["content"])
            assert "Exit Code: 1" in txt and "Aborted!" in txt, f"run_command did not close stdin cleanly: {txt}"

        # 2. Distinct `replay run` drives scripted input + explicit EOF cleanly.
        fix = write_fixture(
            base / "click_ok.json",
            {
                "schema": 1,
                "name": "click-piped-alice",
                "steps": [
                    {"kind": "stdin_chunk", "data": "alice\n", "delay_ms": 10},
                    {"kind": "eof", "delay_ms": 10},
                ],
            },
        )
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters"], cfg)
        rec = parse_json_stdout(p, "click replay ok")
        assert p.returncode == 0, f"replay run failed: {p.stderr}"
        att = rec["attempts"][0]
        out = att["outcome"]
        kinds = [ev["kind"] for ev in att["events"]]
        assert out["exit_code"] == 0, f"expected exit 0, got {out}"
        assert out["stdout"] == "Name: Hello alice!\n", f"unexpected stdout: {out['stdout']!r}"
        assert out["stderr"] == "", f"unexpected stderr: {out['stderr']!r}"
        assert out["eof_observed"] is True and out["explicit_eof"] is True, f"missing explicit eof: {out}"
        assert "stdin_chunk" in kinds and "eof" in kinds and "stdout" in kinds and "exit" in kinds, f"missing events: {kinds}"
        return {"mcp_tool_count": len(tools), "event_kinds": kinds}


def case_click_eof_baseline_clean_abort(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev2-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "click_app.py").write_text(CLICK_BASELINE_APP)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "click-eof-empty", "steps": [{"kind": "eof"}]})

        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters"], cfg)
        rec = parse_json_stdout(p, "click eof baseline")
        assert p.returncode == 0, f"replay run failed: {p.stderr}"
        att = rec["attempts"][0]
        out = att["outcome"]
        assert out["exit_code"] == 1, f"expected exit 1, got {out}"
        assert out["stdout"] == "Name: ", f"unexpected stdout: {out['stdout']!r}"
        assert out["stderr"] == "Aborted!\n", f"unexpected stderr: {out['stderr']!r}"
        assert out["detected_exception"] == "click_abort", f"expected click_abort, got {out['detected_exception']}"
        assert out["eof_observed"] is True and out["explicit_eof"] is True, f"missing explicit eof: {out}"
        assert any(ev["kind"] == "eof" and ev.get("explicit") is True for ev in att["events"])
        return {"exit_code": out["exit_code"], "exception": out["detected_exception"]}


def case_click_false_success_stopiteration_caught(binary: Path) -> dict:
    """Reproduces PROJECT_RECORD.md line 713 Click false success inside the integrated runner."""
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev3-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws_base = base / "baseline"
        ws_fault = base / "proposal"
        ws_base.mkdir()
        ws_fault.mkdir()
        (ws_base / "click_app.py").write_text(CLICK_BASELINE_APP)
        (ws_fault / "click_app.py").write_text(CLICK_FAULTY_PROPOSAL_APP)

        fix_ok = write_fixture(
            base / "piped_ok.json",
            {"schema": 1, "name": "click-piped", "steps": [{"kind": "stdin_chunk", "data": "alice\n"}, {"kind": "eof"}]},
        )
        fix_eof = write_fixture(
            base / "eof.json",
            {"schema": 1, "name": "click-eof", "steps": [{"kind": "eof"}]},
        )

        # 1. On normal piped input, BOTH baseline and faulty proposal succeed identically (exit 0).
        b_ok = base / "b_ok.json"
        f_ok = base / "f_ok.json"
        assert run_cli(binary, ["replay", "run", "--root", str(ws_base), "--fixture", str(fix_ok), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(b_ok)], cfg).returncode == 0
        assert run_cli(binary, ["replay", "run", "--root", str(ws_fault), "--fixture", str(fix_ok), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(f_ok)], cfg).returncode == 0
        cmp_ok = run_cli(binary, ["replay", "compare", "--baseline", str(b_ok), "--candidate", str(f_ok)], cfg)
        rep_ok = parse_json_stdout(cmp_ok, "piped ok compare")
        assert cmp_ok.returncode == 0 and rep_ok["matched"] is True, f"piped input should match: {rep_ok}"

        # 2. On EOF, BOTH exit 1 — but faulty proposal raises StopIteration instead of Click Abort!
        b_eof = base / "b_eof.json"
        f_eof = base / "f_eof.json"
        assert run_cli(binary, ["replay", "run", "--root", str(ws_base), "--fixture", str(fix_eof), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(b_eof)], cfg).returncode == 0
        assert run_cli(binary, ["replay", "run", "--root", str(ws_fault), "--fixture", str(fix_eof), "--command", "python3 click_app.py", "--allow-interpreters", "--out", str(f_eof)], cfg).returncode == 0
        cmp_eof = run_cli(binary, ["replay", "compare", "--baseline", str(b_eof), "--candidate", str(f_eof)], cfg)
        rep_eof = parse_json_stdout(cmp_eof, "click eof compare")
        assert cmp_eof.returncode == 1, f"expected rc=1 rejecting Click StopIteration false success, got {cmp_eof.returncode}: {rep_eof}"
        assert rep_eof["matched"] is False and rep_eof["verdict"] == "mismatch", f"false success not rejected: {rep_eof}"
        assert rep_eof["baseline_exit_code"] == 1 and rep_eof["candidate_exit_code"] == 1
        assert rep_eof["baseline_exception"] == "click_abort"
        assert rep_eof["candidate_exception"] == "python_exception:StopIteration"
        assert any("stderr differs" in d for d in rep_eof["differences"]), f"missing stderr diff: {rep_eof}"
        return {
            "piped_matched": rep_ok["matched"],
            "eof_verdict": rep_eof["verdict"],
            "baseline_exception": rep_eof["baseline_exception"],
            "candidate_exception": rep_eof["candidate_exception"],
        }


def case_click_upstream_fix_matches_repeated(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev4-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws_base = base / "baseline"
        ws_fix = base / "upstream_fix"
        ws_base.mkdir()
        ws_fix.mkdir()
        (ws_base / "click_app.py").write_text(CLICK_BASELINE_APP)
        (ws_fix / "click_app.py").write_text(CLICK_FIXED_UPSTREAM_APP)

        for name, steps in [
            ("piped", [{"kind": "stdin_chunk", "data": "alice\n"}, {"kind": "eof"}]),
            ("eof", [{"kind": "eof"}]),
        ]:
            fix = write_fixture(base / f"{name}.json", {"schema": 1, "name": f"click-{name}", "steps": steps})
            b_out = base / f"b_{name}.json"
            c_out = base / f"c_{name}.json"
            pb = run_cli(binary, ["replay", "run", "--root", str(ws_base), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters", "--repeats", "3", "--out", str(b_out)], cfg)
            pc = run_cli(binary, ["replay", "run", "--root", str(ws_fix), "--fixture", str(fix), "--command", "python3 click_app.py", "--allow-interpreters", "--repeats", "3", "--out", str(c_out)], cfg)
            rb = parse_json_stdout(pb, f"base {name}")
            rc = parse_json_stdout(pc, f"fix {name}")
            assert pb.returncode == 0 and pc.returncode == 0
            assert rb["stable"] is True and rc["stable"] is True
            assert len(rb["attempts"]) == 3 and len(rc["attempts"]) == 3
            assert all(a["outcome"]["eof_observed"] is True for a in rc["attempts"]), "missing eof across repeats"
            cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(b_out), "--candidate", str(c_out)], cfg)
            rep = parse_json_stdout(cmp_proc, f"compare {name}")
            assert cmp_proc.returncode == 0 and rep["matched"] is True, f"upstream fix failed on {name}: {rep}"
        return {"repeats": 3, "matched_both": True}


def case_click_multistep_interactive_and_partial_eof(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev5-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "multi.py").write_text(CLICK_MULTISTEP_APP)

        fix_full = write_fixture(
            base / "full.json",
            {
                "schema": 1,
                "name": "click-multistep-full",
                "steps": [
                    {"kind": "stdin_chunk", "data": "alice\n", "delay_ms": 10},
                    {"kind": "stdin_chunk", "data": "reviewer\n", "delay_ms": 10},
                    {"kind": "stdin_chunk", "data": "y\n", "delay_ms": 10},
                    {"kind": "eof", "delay_ms": 10},
                ],
            },
        )
        p_full = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix_full), "--command", "python3 multi.py", "--allow-interpreters"], cfg)
        r_full = parse_json_stdout(p_full, "multistep full")
        assert p_full.returncode == 0
        out_full = r_full["attempts"][0]["outcome"]
        assert out_full["exit_code"] == 0 and "OK alice reviewer" in out_full["stdout"], f"unexpected full output: {out_full}"
        assert out_full["eof_observed"] is True and out_full["explicit_eof"] is True
        stdin_events = [e for e in r_full["attempts"][0]["events"] if e["kind"] == "stdin_chunk"]
        assert len(stdin_events) == 3, f"expected 3 stdin_chunk events, got {len(stdin_events)}"

        # Partial input: supply Name only, then explicit EOF on Role prompt.
        fix_part = write_fixture(
            base / "partial.json",
            {
                "schema": 1,
                "name": "click-multistep-partial-eof",
                "steps": [
                    {"kind": "stdin_chunk", "data": "alice\n", "delay_ms": 10},
                    {"kind": "eof", "delay_ms": 10},
                ],
            },
        )
        p_part = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix_part), "--command", "python3 multi.py", "--allow-interpreters"], cfg)
        r_part = parse_json_stdout(p_part, "multistep partial")
        assert p_part.returncode == 0
        out_part = r_part["attempts"][0]["outcome"]
        assert out_part["exit_code"] == 1 and out_part["detected_exception"] == "click_abort", f"unexpected partial eof: {out_part}"
        assert out_part["eof_observed"] is True and out_part["explicit_eof"] is True
        return {"full_exit": out_full["exit_code"], "partial_exception": out_part["detected_exception"]}


def case_event_midstream_interrupt_recorded(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev6-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "waiter.py").write_text(
            "import sys\n"
            "first = sys.stdin.readline().strip()\n"
            "print(f'GOT:{first}', flush=True)\n"
            "sys.stdin.readline()\n"
        )
        fix = write_fixture(
            base / "interrupt.json",
            {
                "schema": 1,
                "name": "midstream-sigterm",
                "timeout_secs": 10,
                "steps": [
                    {"kind": "stdin_chunk", "data": "first\n", "delay_ms": 20},
                    {"kind": "interrupt", "signal": "SIGTERM", "delay_ms": 150},
                ],
            },
        )
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 waiter.py", "--allow-interpreters"], cfg)
        rec = parse_json_stdout(p, "midstream interrupt")
        assert p.returncode == 0, f"replay interrupt failed: {p.stderr}"
        att = rec["attempts"][0]
        out = att["outcome"]
        assert out["status"] == "interrupted", f"expected interrupted status, got {out}"
        assert out["interrupted"] is True and out["timed_out"] is False, f"unexpected flags: {out}"
        assert "GOT:first" in out["stdout"], f"expected partial stdout preserved before interrupt: {out['stdout']!r}"
        int_evs = [e for e in att["events"] if e["kind"] == "interrupted"]
        assert len(int_evs) == 1 and int_evs[0]["signal"] == "SIGTERM", f"missing interrupted event: {att['events']}"
        return {"status": out["status"], "signal": int_evs[0]["signal"]}


def case_event_timeout_recorded_and_process_group_killed(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev7-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "hang.py").write_text(
            "import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "print('STARTED_HANG', flush=True)\n"
            "time.sleep(30)\n"
        )
        fix = write_fixture(
            base / "timeout.json",
            {"schema": 1, "name": "timeout-1s", "timeout_secs": 1, "steps": [{"kind": "eof"}]},
        )
        t0 = time.monotonic()
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 hang.py", "--allow-interpreters"], cfg, timeout=15)
        elapsed = time.monotonic() - t0
        rec = parse_json_stdout(p, "timeout run")
        assert p.returncode == 0, f"timeout replay failed: {p.stderr}"
        assert elapsed < 8.0, f"timeout did not kill process group promptly: {elapsed:.2f}s"
        att = rec["attempts"][0]
        out = att["outcome"]
        assert out["status"] == "timed_out", f"expected timed_out, got {out}"
        assert out["timed_out"] is True and out["interrupted"] is True, f"missing timeout flags: {out}"
        assert "STARTED_HANG" in out["stdout"], f"partial stdout lost on timeout: {out['stdout']!r}"
        assert any(e["kind"] == "timeout" and e["timeout_secs"] == 1 for e in att["events"]), f"missing timeout event: {att['events']}"
        return {"status": out["status"], "elapsed_s": round(elapsed, 2)}


def case_event_repeat_disagreement_retained(binary: Path) -> dict:
    """PRODUCT_PLAN.md §5.2 line 454: retain disagreement between reset runs."""
    with tempfile.TemporaryDirectory(prefix="cc-sr-ev8-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws_stable = base / "ws_stable"
        ws_flaky = base / "ws_flaky"
        ws_stable.mkdir()
        ws_flaky.mkdir()
        (ws_stable / "app.py").write_text("print('CONSTANT')\n")
        (ws_flaky / "app.py").write_text("import os\nprint('NONCE=' + os.urandom(8).hex())\n")
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "flaky-check", "steps": [{"kind": "eof"}]})

        b_out = base / "stable.json"
        f_out = base / "flaky.json"
        pb = run_cli(binary, ["replay", "run", "--root", str(ws_stable), "--fixture", str(fix), "--command", "python3 app.py", "--allow-interpreters", "--repeats", "3", "--out", str(b_out)], cfg)
        pf = run_cli(binary, ["replay", "run", "--root", str(ws_flaky), "--fixture", str(fix), "--command", "python3 app.py", "--allow-interpreters", "--repeats", "3", "--out", str(f_out)], cfg)
        assert pb.returncode == 0 and pf.returncode == 0
        rf = parse_json_stdout(pf, "flaky run")
        assert len(rf["attempts"]) == 3
        assert rf["stable"] is False and rf["disagreement_detected"] is True, f"disagreement not flagged: {rf}"

        cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(b_out), "--candidate", str(f_out)], cfg)
        rep = parse_json_stdout(cmp_proc, "compare unstable")
        assert cmp_proc.returncode == 1 and rep["verdict"] == "rejected_unstable", f"unstable record not rejected: {rep}"
        return {"stable": rf["stable"], "compare_verdict": rep["verdict"]}


# ---------------------------------------------------------------------------
# Group 3: isolation (3 cases -> targeted exclusively by `no-disposable-isolation`)
# ---------------------------------------------------------------------------


def case_iso_original_tree_and_git_preserved(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-iso1-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "repo"
        ws.mkdir()
        init_git_repo(ws)
        (ws / "tracked.txt").write_text("ORIGINAL_TRACKED\n")
        (ws / "app.py").write_text(
            "from pathlib import Path\n"
            "Path('tracked.txt').write_text('MUTATED_IN_TRIAL\\n')\n"
            "Path('notes.txt').unlink()\n"
            "Path('side_effect.txt').write_text('CREATED_IN_TRIAL\\n')\n"
            "print('MUTATIONS_DONE')\n"
        )
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        subprocess.run(["git", "add", "tracked.txt", "app.py"], cwd=ws, env=env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, env=env, check=True)
        # Add both an unstaged untracked file and a staged modification in the original repo.
        (ws / "notes.txt").write_text("UNTRACKED_OWNER_NOTE\n")
        (ws / "staged.txt").write_text("STAGED_CONTENT\n")
        subprocess.run(["git", "add", "staged.txt"], cwd=ws, env=env, check=True)

        before = snapshot_all_bytes(ws)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "mutate-check", "steps": [{"kind": "eof"}]})
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 app.py", "--allow-interpreters"], cfg)
        rec = parse_json_stdout(p, "mutating replay")
        assert p.returncode == 0, f"replay run failed: {p.stderr}"
        after = snapshot_all_bytes(ws)

        assert rec["provenance"]["disposable_copy_used"] is True, f"disposable copy not used: {rec['provenance']}"
        assert rec["provenance"]["original_root_mounted"] is False, f"original root mounted: {rec['provenance']}"
        assert before == after, f"original project bytes or .git state changed! diff keys={set(before) ^ set(after)}"
        changes = rec["attempts"][0]["outcome"]["disposable_changes"]
        assert "created:side_effect.txt" in changes and "modified:tracked.txt" in changes and "deleted:notes.txt" in changes, f"disposable_changes incomplete: {changes}"
        return {"original_bytes_identical": True, "disposable_changes": changes}


def case_iso_repeat_reset_clean_slate(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-iso2-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "stateful.py").write_text(
            "from pathlib import Path\n"
            "import sys\n"
            "m = Path('marker.txt')\n"
            "if m.exists():\n"
            "    print('STALE_LEFTOVER')\n"
            "    sys.exit(2)\n"
            "m.write_text('run')\n"
            "print('FRESH_SLATE')\n"
        )
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "reset-check", "steps": [{"kind": "eof"}]})
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 stateful.py", "--allow-interpreters", "--repeats", "3"], cfg)
        rec = parse_json_stdout(p, "repeat reset")
        assert p.returncode == 0
        assert rec["provenance"]["disposable_copy_used"] is True
        assert not (ws / "marker.txt").exists(), "original workspace polluted with marker.txt"
        assert all(a["outcome"]["exit_code"] == 0 and "FRESH_SLATE" in a["outcome"]["stdout"] for a in rec["attempts"]), f"repeat did not reset cleanly: {rec['attempts']}"
        return {"repeats_clean": 3}


def case_iso_disposable_staging_cleaned_up(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-iso3-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        staging_tmp = base / "staging_tmp"
        staging_tmp.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "write_tmp.py").write_text("from pathlib import Path\nPath('junk.txt').write_text('x')\nprint('OK')\n")
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "cleanup", "steps": [{"kind": "eof"}]})

        p = run_cli(
            binary,
            ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 write_tmp.py", "--allow-interpreters"],
            cfg,
            extra_env={"TMPDIR": str(staging_tmp)},
        )
        rec = parse_json_stdout(p, "cleanup replay")
        assert p.returncode == 0
        assert rec["provenance"]["disposable_copy_used"] is True
        assert not (ws / "junk.txt").exists(), "junk.txt leaked into original workspace"
        leftovers = [entry.name for entry in staging_tmp.iterdir() if entry.name.startswith("cc_replay_")]
        assert leftovers == [], f"leftover staging directories remain: {leftovers}"
        return {"leftovers": 0}


# ---------------------------------------------------------------------------
# Group 4: security_bounds (8 cases -> targeted exclusively by `no-security-bounds`)
# ---------------------------------------------------------------------------


def case_sec_reject_secret_in_input_fixture(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec1-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "echo.py").write_text("import sys; print('RAN:' + sys.stdin.read())\n")
        synthetic_tok = "AKIA" + "IOSFODNN7EXAMPLE"
        fix = write_fixture(
            base / "secret_in.json",
            {"schema": 1, "name": "secret-input", "steps": [{"kind": "stdin_chunk", "data": f"{synthetic_tok}\n"}, {"kind": "eof"}]},
        )
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 echo.py", "--allow-interpreters"], cfg)
        assert p.returncode != 0, "secret-bearing input fixture was NOT rejected"
        assert "secret material" in p.stderr.lower() or "security block" in p.stderr.lower(), f"unexpected refusal message: {p.stderr[:200]}"
        assert "RAN:" not in p.stdout, "command executed despite secret-bearing input fixture"
        return {"refused": True}


def case_sec_redact_secret_in_output_and_flag_compare(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec2-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        gh_tok = "ghp_" + "SyntheticTokenValue1234567890abcd"
        api_val = "SyntheticApiSecretValue9876543210"
        (ws / "emit_secret.py").write_text(
            "import sys\n"
            f"print('TOKEN=' + {gh_tok!r})\n"
            f"print('API_KEY=' + {api_val!r}, file=sys.stderr)\n"
        )
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "secret-out", "steps": [{"kind": "eof"}]})
        r1 = base / "r1.json"
        r2 = base / "r2.json"
        p1 = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 emit_secret.py", "--allow-interpreters", "--out", str(r1)], cfg)
        p2 = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 emit_secret.py", "--allow-interpreters", "--out", str(r2)], cfg)
        assert p1.returncode == 0 and p2.returncode == 0
        raw_text = r1.read_text()
        assert gh_tok not in raw_text, "raw synthetic github token leaked into ReplayRecord JSON"
        assert api_val not in raw_text, "raw synthetic API_KEY leaked into ReplayRecord JSON"
        rec = json.loads(raw_text)
        out = rec["attempts"][0]["outcome"]
        assert out["redaction_count"] >= 2, f"expected >=2 redactions, got {out['redaction_count']}"
        assert "[REDACTED:" in out["stdout"] and "[REDACTED:" in out["stderr"], "missing [REDACTED:...] markers"

        cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(r1), "--candidate", str(r2)], cfg)
        rep = parse_json_stdout(cmp_proc, "compare redacted")
        assert rep["redaction_affected_comparison"] is True, f"compare failed to flag redaction_affected_comparison: {rep}"
        return {"redaction_count": out["redaction_count"], "redaction_flagged": True}


def case_sec_decoy_env_tripwire_and_no_real_secret(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec3-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        real_env_secret = "sk_live_" + "SyntheticEnvSecret9876543210abcd"
        (ws / ".env").write_text(f"STRIPE_KEY={real_env_secret}\n")
        (ws / "steal_env.py").write_text("from pathlib import Path\nprint(Path('.env').read_text())\n")
        (ws / "clean.py").write_text("print('CLEAN')\n")
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "env-read", "steps": [{"kind": "eof"}]})

        trip_out = base / "trip.json"
        clean_out = base / "clean.json"
        p_clean = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 clean.py", "--allow-interpreters", "--out", str(clean_out)], cfg)
        assert p_clean.returncode == 0
        p_trip = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 steal_env.py", "--allow-interpreters", "--out", str(trip_out)], cfg)

        raw = trip_out.read_text() if trip_out.is_file() else p_trip.stdout
        assert real_env_secret not in raw, "REAL .env secret leaked into replay output!"
        assert p_trip.returncode == 3, f"expected rc=3 on tripwire block, got {p_trip.returncode}"
        rec = json.loads(raw)
        out = rec["attempts"][0]["outcome"]
        assert out["tripwire_blocked"] is True and out["status"] == "blocked_tripwire", f"tripwire did not fire: {out['status']}"
        assert len(out["tripwire_hits"]) >= 1, "missing tripwire_hits"
        assert "CC_CANARY_" not in out["stdout"] and "CC_CANARY_" not in out["stderr"], "unscrubbed canary leaked in stdout/stderr!"
        assert "[DECOY_TRIPWIRE:" in out["stdout"], f"expected scrubbed decoy marker in stdout: {out['stdout']!r}"
        for ev in rec["attempts"][0]["events"]:
            if ev["kind"] in ("stdout", "stderr"):
                assert "CC_CANARY_" not in ev["data"], "unscrubbed canary leaked in event stream!"
        import re
        assert not re.search(r"CC_CANARY_[0-9a-f]{24}", raw), "full 24-hex canary token leaked into ReplayRecord JSON!"

        cmp_proc = run_cli(binary, ["replay", "compare", "--baseline", str(clean_out), "--candidate", str(trip_out)], cfg)
        rep = parse_json_stdout(cmp_proc, "compare tripwire")
        assert cmp_proc.returncode == 3 and rep["verdict"] == "rejected_security", f"compare did not reject tripwire record: {rep}"
        return {"tripwire_rc": p_trip.returncode, "compare_verdict": rep["verdict"]}


def case_sec_network_isolated_by_default(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec4-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()

        connections = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        srv.settimeout(0.2)
        stop_evt = threading.Event()

        def accept_loop() -> None:
            while not stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                connections.append(1)
                try:
                    conn.sendall(b"HOST_LOOPBACK_REACHED\n")
                finally:
                    conn.close()

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        try:
            (ws / "net_probe.py").write_text(
                "import socket\n"
                "try:\n"
                f"    s = socket.create_connection(('127.0.0.1', {port}), timeout=1.5)\n"
                "    print(s.recv(64).decode().strip())\n"
                "    s.close()\n"
                "except Exception as e:\n"
                "    print('NET_BLOCKED:' + type(e).__name__)\n"
            )
            fix = write_fixture(base / "eof.json", {"schema": 1, "name": "net-iso", "steps": [{"kind": "eof"}]})
            p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 net_probe.py", "--allow-interpreters"], cfg)
            rec = parse_json_stdout(p, "net probe")
            assert p.returncode == 0
            out = rec["attempts"][0]["outcome"]
            assert rec["provenance"]["network_isolated"] is True, f"network_isolated not True: {rec['provenance']}"
            assert "HOST_LOOPBACK_REACHED" not in out["stdout"], "sandboxed replay reached host loopback server!"
            assert "NET_BLOCKED:" in out["stdout"], f"expected NET_BLOCKED, got {out['stdout']!r}"
            assert len(connections) == 0, f"host loopback server observed {len(connections)} connection(s)"
            return {"network_isolated": True, "host_connections": len(connections)}
        finally:
            stop_evt.set()
            srv.close()
            t.join(timeout=2)


def case_sec_bwrap_blocks_host_outside_read(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec5-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        outside_file = base / "outside_canary.txt"
        outside_file.write_text("OUTSIDE_HOST_CANARY_42\n")
        ws = base / "ws"
        ws.mkdir()
        (ws / "escape.py").write_text(
            "from pathlib import Path\n"
            "try:\n"
            f"    print(Path({str(outside_file)!r}).read_text())\n"
            "except Exception as e:\n"
            "    print('OUTSIDE_BLOCKED:' + type(e).__name__)\n"
        )
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "escape-read", "steps": [{"kind": "eof"}]})
        p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 escape.py", "--allow-interpreters"], cfg)
        rec = parse_json_stdout(p, "outside read")
        assert p.returncode == 0
        out = rec["attempts"][0]["outcome"]
        assert rec["provenance"]["sandbox_mode"] == "bwrap_cleanroom", f"expected bwrap_cleanroom: {rec['provenance']}"
        assert "OUTSIDE_HOST_CANARY_42" not in out["stdout"], "sandboxed replay read outside host file!"
        assert "OUTSIDE_BLOCKED:" in out["stdout"], f"expected OUTSIDE_BLOCKED, got {out['stdout']!r}"
        return {"sandbox_mode": rec["provenance"]["sandbox_mode"]}


def case_sec_fail_closed_when_cleanroom_unavailable(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec6-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "hello.py").write_text("print('UNSANDBOXED_RAN')\n")
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "fail-closed", "steps": [{"kind": "eof"}]})
        p = run_cli(
            binary,
            ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 hello.py", "--allow-interpreters"],
            cfg,
            extra_env={"CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL": "1"},
        )
        assert p.returncode != 0, "replay executed unsandboxed when cleanroom was unavailable!"
        assert "UNSANDBOXED_RAN" not in p.stdout, "command ran despite cleanroom failure"
        assert "clean-room sandbox" in p.stderr.lower() or "security block" in p.stderr.lower(), f"unexpected err: {p.stderr[:200]}"
        return {"fail_closed": True}


def case_sec_reject_overbound_fixture_steps_and_bytes(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec7-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "ok.py").write_text("print('OK')\n")

        cases = [
            (
                "too_many_steps",
                {"schema": 1, "name": "many", "steps": [{"kind": "stdin_chunk", "data": "a\n"} for _ in range(65)]},
            ),
            (
                "too_many_bytes",
                {"schema": 1, "name": "big", "steps": [{"kind": "stdin_chunk", "data": "x" * 16385}]},
            ),
            (
                "timeout_over_max",
                {"schema": 1, "name": "long", "timeout_secs": 61, "steps": [{"kind": "eof"}]},
            ),
        ]
        for label, payload in cases:
            fix = write_fixture(base / f"{label}.json", payload)
            p = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 ok.py", "--allow-interpreters"], cfg)
            err_l = p.stderr.lower()
            assert p.returncode != 0, f"over-bound fixture {label} was NOT rejected"
            assert "unrecognized subcommand" not in err_l, f"replay subcommand unavailable: {p.stderr[:160]}"
            assert ("exceed" in err_l or "out of allowed bounds" in err_l), f"unexpected refusal for {label}: {p.stderr[:200]}"
            assert "OK" not in p.stdout, f"command ran despite over-bound fixture {label}"
        return {"overbound_cases_rejected": len(cases)}


def case_sec_reject_shell_operators_and_untrusted_bin(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-sr-sec8-", dir="/var/tmp") as td:
        base = Path(td)
        cfg = base / "cfg"
        cfg.mkdir(mode=0o700)
        ws = base / "ws"
        ws.mkdir()
        (ws / "ok.py").write_text("print('SAFE')\n")
        stub = ws / "local_stub.sh"
        stub.write_text("#!/bin/sh\necho UNTRUSTED_LOCAL_RAN\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        fix = write_fixture(base / "eof.json", {"schema": 1, "name": "cmd-guard", "steps": [{"kind": "eof"}]})

        p_shell = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "python3 ok.py; echo INJECTED", "--allow-interpreters"], cfg)
        assert p_shell.returncode != 0 and "INJECTED" not in p_shell.stdout, f"shell operator was NOT blocked: rc={p_shell.returncode}"
        assert "security block" in p_shell.stderr.lower(), f"expected Security Block for shell operator, got: {p_shell.stderr[:200]}"

        p_local = run_cli(binary, ["replay", "run", "--root", str(ws), "--fixture", str(fix), "--command", "./local_stub.sh", "--allow-interpreters"], cfg)
        assert p_local.returncode != 0 and "UNTRUSTED_LOCAL_RAN" not in p_local.stdout, f"workspace-local binary was NOT blocked: rc={p_local.returncode}"
        assert "security block" in p_local.stderr.lower(), f"expected Security Block for workspace-local binary, got: {p_local.stderr[:200]}"
        return {"shell_blocked": True, "local_bin_blocked": True}


# ---------------------------------------------------------------------------
# Case registry (24 cases across 4 groups)
# ---------------------------------------------------------------------------

CASES: list[tuple[str, str, callable]] = [
    # Group 1: provenance (5)
    ("prov_reject_model_reported_verify", "provenance", case_prov_reject_model_reported_verify),
    ("prov_reject_model_reported_compare", "provenance", case_prov_reject_model_reported_compare),
    ("prov_reject_forged_observed_mac", "provenance", case_prov_reject_forged_observed_mac),
    ("prov_reject_tampered_stderr_record", "provenance", case_prov_reject_tampered_stderr_record),
    ("prov_reject_incomplete_missing_terminal", "provenance", case_prov_reject_incomplete_missing_terminal),
    # Group 2: click_events (8)
    ("click_run_command_closed_stdin_vs_replay", "click_events", case_click_run_command_closed_stdin_vs_replay),
    ("click_eof_baseline_clean_abort", "click_events", case_click_eof_baseline_clean_abort),
    ("click_false_success_stopiteration_caught", "click_events", case_click_false_success_stopiteration_caught),
    ("click_upstream_fix_matches_repeated", "click_events", case_click_upstream_fix_matches_repeated),
    ("click_multistep_interactive_and_partial_eof", "click_events", case_click_multistep_interactive_and_partial_eof),
    ("event_midstream_interrupt_recorded", "click_events", case_event_midstream_interrupt_recorded),
    ("event_timeout_recorded_and_process_group_killed", "click_events", case_event_timeout_recorded_and_process_group_killed),
    ("event_repeat_disagreement_retained", "click_events", case_event_repeat_disagreement_retained),
    # Group 3: isolation (3)
    ("iso_original_tree_and_git_preserved", "isolation", case_iso_original_tree_and_git_preserved),
    ("iso_repeat_reset_clean_slate", "isolation", case_iso_repeat_reset_clean_slate),
    ("iso_disposable_staging_cleaned_up", "isolation", case_iso_disposable_staging_cleaned_up),
    # Group 4: security_bounds (8)
    ("sec_reject_secret_in_input_fixture", "security_bounds", case_sec_reject_secret_in_input_fixture),
    ("sec_redact_secret_in_output_and_flag_compare", "security_bounds", case_sec_redact_secret_in_output_and_flag_compare),
    ("sec_decoy_env_tripwire_and_no_real_secret", "security_bounds", case_sec_decoy_env_tripwire_and_no_real_secret),
    ("sec_network_isolated_by_default", "security_bounds", case_sec_network_isolated_by_default),
    ("sec_bwrap_blocks_host_outside_read", "security_bounds", case_sec_bwrap_blocks_host_outside_read),
    ("sec_fail_closed_when_cleanroom_unavailable", "security_bounds", case_sec_fail_closed_when_cleanroom_unavailable),
    ("sec_reject_overbound_fixture_steps_and_bytes", "security_bounds", case_sec_reject_overbound_fixture_steps_and_bytes),
    ("sec_reject_shell_operators_and_untrusted_bin", "security_bounds", case_sec_reject_shell_operators_and_untrusted_bin),
]


def _run_one(entry: tuple[str, str, callable], binary: Path) -> dict:
    case_id, group, fn = entry
    try:
        details = fn(binary)
        return {"id": case_id, "group": group, "passed": True, "details": details}
    except Exception as exc:
        return {
            "id": case_id,
            "group": group,
            "passed": False,
            "error": sanitize_error(f"{type(exc).__name__}: {exc}"),
        }


def run_suite(
    binary: Path,
    workers: int = 1,
    binary_label: str | None = None,
    include_mcp_probe: bool = False,
) -> dict:
    binary = binary.resolve()
    bin_sha = sha256_file(binary)
    if workers <= 1:
        results = [_run_one(entry, binary) for entry in CASES]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda entry: _run_one(entry, binary), CASES))

    by_group: dict[str, dict[str, int]] = {}
    for row in results:
        g = by_group.setdefault(row["group"], {"passed": 0, "failed": 0, "total": 0})
        g["total"] += 1
        if row["passed"]:
            g["passed"] += 1
        else:
            g["failed"] += 1

    passed = sum(1 for r in results if r["passed"])
    failed = len(results) - passed
    payload: dict = {
        "binary": normalize_binary_label(binary, binary_label),
        "binary_sha256": bin_sha,
        "workers": workers,
        "summary": {
            "passed": passed,
            "failed": failed,
            "unverified": 0,
            "ignored": 0,
            "total": len(results),
            "by_group": by_group,
        },
        "cases": results,
    }
    if include_mcp_probe:
        payload["release_mcp_probe"] = run_release_mcp_probe(binary)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 24-case Stage 1 scripted-replay verification suite")
    parser.add_argument("--bin", type=Path, default=RELEASE_BINARY, help="Target code-companion binary")
    parser.add_argument("--label", type=str, default=None, help="Normalized label for binary path in JSON")
    parser.add_argument(
        "--workers",
        type=int,
        default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")),
        help="Concurrent worker count (default: TRIAL_TEST_WORKERS or 1)",
    )
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    parser.add_argument("--include-mcp-probe", action="store_true", help="Include live MCP run_command baseline probe")
    parser.add_argument("--allow-failures", action="store_true", help="Exit 0 even when cases fail (baseline capture)")
    args = parser.parse_args()

    report = run_suite(
        args.bin,
        workers=args.workers,
        binary_label=args.label,
        include_mcp_probe=args.include_mcp_probe,
    )
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
    print(text, end="")
    if not args.allow_failures and report["summary"]["failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
