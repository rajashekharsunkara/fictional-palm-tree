"""30-case individual verification suite for PRODUCT_PLAN.md §5.3 line 500 & lines 533-535.

Exercises real CLI `verify` and `hook run-stop` invocations against fresh disposable
workspaces under `/var/tmp` outside any ancestor `.git` directory. Runs EVERY case
individually (never fail-fast), supports `TRIAL_TEST_WORKERS=1` and `4`, normalizes
all recorded paths so zero host home-directory paths or secrets ever appear, and cleans up every
`/var/tmp` workspace on exit (restoring chmod 0000 permissions first).

Groups (exact 8 + 6 + 10 + 6 = 30 partition matching the 4 negative controls):
- stop_claims (8 cases): stop-gate claim blocking on AllowNotVerified, AllowRetryCapReached,
  blocked sandbox, skipped ruff coexistence, owner_objective_met unverified, PR claim blocking,
  and human-approved baseline honesty.
- static_only (6 cases): static-only CLI `--no-tests`, default `Never`, `auto_skipped`,
  PR claim blocking under static-only, and `hook run-stop --no-run-tests` separation.
- invalidation_drift (10 cases): deterministic concurrent tree-drift invalidation during
  passing `pytest` (verify + stop hook) and `--check-record` input-change & widened-boundary
  invalidation across all input dimensions.
- evidence_manifest (6 cases): full VerificationEvidence & RerunEvidence field binding,
  baseline test content digests, secret redaction, unavailable input documentation,
  per-candidate check accounting buckets, and Rust Cargo lockfile/toolchain provenance.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
DEFAULT_RELEASE_BIN = REPO / "code-companion-rs/target/release/code-companion"

EXPECTED_GROUPS = {
    "stop_claims": 8,
    "static_only": 6,
    "invalidation_drift": 10,
    "evidence_manifest": 6,
}


# ---------------------------------------------------------------------------
# Fixture & Subprocess Helpers (all inside /var/tmp, outside any .git)
# ---------------------------------------------------------------------------

def _restore_perms_tree(root: Path) -> None:
    if not root.exists():
        return
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            p = Path(dirpath) / d
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for f in filenames:
            p = Path(dirpath) / f
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass


class DisposableWorkspace:
    def __init__(self, prefix: str = "cc-stop-case-"):
        self.root = Path(tempfile.mkdtemp(prefix=prefix, dir="/var/tmp"))
        self.ws = self.root / "ws"
        self.cfg = self.root / "cfg"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.cfg.mkdir(parents=True, exist_ok=True)

    def __enter__(self) -> "DisposableWorkspace":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        _restore_perms_tree(self.root)
        shutil.rmtree(self.root, ignore_errors=True)


def run_git(ws: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=ws,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def init_git(ws: Path) -> None:
    run_git(ws, "init", "-b", "main")
    run_git(ws, "config", "user.email", "stop-evidence@example.invalid")
    run_git(ws, "config", "user.name", "Stop Evidence Lab")


def commit_all(ws: Path, msg: str) -> str:
    run_git(ws, "add", "-A")
    run_git(ws, "commit", "-m", msg)
    return run_git(ws, "rev-parse", "HEAD")


def make_python_repo(ws: Path, failing: bool = False) -> str:
    init_git(ws)
    (ws / "tests" / "fixtures").mkdir(parents=True, exist_ok=True)
    (ws / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        encoding="utf-8",
    )
    (ws / "requirements.txt").write_text("# demo deps\n", encoding="utf-8")
    (ws / "tests" / "fixtures" / "sample.json").write_text(
        "{\"a\": 2, \"b\": 3, \"expected\": 5}\n",
        encoding="utf-8",
    )
    (ws / "app.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    test_body = (
        "import json\n"
        "from pathlib import Path\n"
        "from app import add\n\n\n"
        "def test_add():\n"
        "    data = json.loads(Path('tests/fixtures/sample.json').read_text(encoding='utf-8'))\n"
        "    assert add(data['a'], data['b']) == data['expected']\n"
    )
    if failing:
        test_body += "\n\ndef test_intentional_fail():\n    assert add(1, 1) == 999\n"
    (ws / "tests" / "test_app.py").write_text(test_body, encoding="utf-8")
    (ws / "README.md").write_text("# Demo\n", encoding="utf-8")
    return commit_all(ws, "baseline")


def make_node_repo(ws: Path) -> str:
    init_git(ws)
    (ws / "test").mkdir(parents=True, exist_ok=True)
    (ws / "package.json").write_text(
        '{"name":"demo-node","scripts":{"test":"node --test"}}\n',
        encoding="utf-8",
    )
    (ws / "app.js").write_text("exports.add = (a, b) => a + b;\n", encoding="utf-8")
    (ws / "test" / "app.test.js").write_text(
        "const assert = require('node:assert');\n"
        "const { add } = require('../app');\n"
        "assert.strictEqual(add(2, 2), 4);\n",
        encoding="utf-8",
    )
    return commit_all(ws, "baseline node")


def make_go_repo(ws: Path) -> str:
    init_git(ws)
    (ws / "go.mod").write_text("module example.invalid/demo\n\ngo 1.22\n", encoding="utf-8")
    (ws / "calc.go").write_text(
        "package demo\n\nfunc Add(a, b int) int { return a + b }\n",
        encoding="utf-8",
    )
    (ws / "calc_test.go").write_text(
        'package demo\nimport "testing"\nfunc TestAdd(t *testing.T) { if Add(2, 2) != 4 { t.Fail() } }\n',
        encoding="utf-8",
    )
    return commit_all(ws, "baseline go")


def make_rust_repo(ws: Path) -> str:
    init_git(ws)
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    (ws / "Cargo.toml").write_text(
        '[package]\nname = "tiny_stop_ev"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (ws / "Cargo.lock").write_text(
        "# This file is automatically @generated by Cargo.\n"
        "# It is not intended for manual editing.\n"
        "version = 4\n\n"
        "[[package]]\n"
        'name = "tiny_stop_ev"\n'
        'version = "0.1.0"\n',
        encoding="utf-8",
    )
    (ws / "src" / "lib.rs").write_text(
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        encoding="utf-8",
    )
    (ws / "tests" / "basic.rs").write_text(
        "#[test]\nfn test_add() {\n    assert_eq!(tiny_stop_ev::add(2, 3), 5);\n}\n",
        encoding="utf-8",
    )
    return commit_all(ws, "baseline rust")


def run_cc(
    binary: Path,
    cfg_dir: Path,
    args: list[str],
    extra_env: dict[str, str] | None = None,
    stdin_text: str | None = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["CODE_COMPANION_CONFIG_DIR"] = str(cfg_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [str(binary), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )


def run_cc_pty_approve(binary: Path, cfg_dir: Path, ws: Path, base_sha: str) -> tuple[int, str]:
    """Run real `hook approve-tests` over a PTY sending 'yes\\n'."""
    env = os.environ.copy()
    env["CODE_COMPANION_CONFIG_DIR"] = str(cfg_dir)
    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            [str(binary), "hook", "approve-tests", "--root", str(ws), "--base", base_sha],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1
        output = bytearray()
        sent_yes = False
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([master_fd], [], [], 0.1)
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output.extend(chunk)
                if not sent_yes and b"Type 'yes'" in output:
                    os.write(master_fd, b"yes\n")
                    sent_yes = True
            if proc.poll() is not None and not rlist:
                break
        rc = proc.wait(timeout=10)
        return rc, output.decode("utf-8", errors="replace")
    finally:
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass


def parse_json_stdout(res: subprocess.CompletedProcess[str], ctx: str) -> dict:
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"{ctx}: expected valid JSON on stdout (rc={res.returncode}), got error {exc}; "
            f"stdout={res.stdout[:240]!r} stderr={res.stderr[:240]!r}"
        ) from exc


def find_eval(evals: list[dict], claim_id: str) -> dict:
    for e in evals:
        if e.get("claim_id") == claim_id:
            return e
    raise AssertionError(f"missing claim_evaluation {claim_id!r} in {[e.get('claim_id') for e in evals]}")


def read_gate_state(ws: Path) -> dict:
    p = ws / ".code-companion" / "gate_state.json"
    assert p.is_file(), f"missing gate_state.json at {p}"
    return json.loads(p.read_text(encoding="utf-8"))


def read_last_stop(ws: Path) -> dict:
    p = ws / ".code-companion" / "last_stop_decision.json"
    assert p.is_file(), f"missing last_stop_decision.json at {p}"
    return json.loads(p.read_text(encoding="utf-8"))


def assert_no_home_leak(obj: object, label: str) -> None:
    raw = json.dumps(obj)
    forbidden = "/" + "home" + "/"
    assert forbidden not in raw, f"{label}: leaked host home-directory path in JSON"


# ---------------------------------------------------------------------------
# Group 1: stop_claims (8 cases) -> targeted exclusively by no-stop-claim-guard
# ---------------------------------------------------------------------------

def case_stop_unsupported_node_allow_not_verified(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_node_repo(d.ws)
        ss = run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-node"])
        assert ss.returncode == 0, ss.stderr
        (d.ws / "app.js").write_text("exports.add = (a, b) => a + b;\nexports.id = x => x;\n", encoding="utf-8")
        commit_all(d.ws, "clean js change")

        res = run_cc(
            binary,
            d.cfg,
            ["hook", "run-stop", "--root", str(d.ws), "--session-id", "s-node", "--format", "json"],
        )
        assert res.returncode == 0, f"expected exit 0 AllowNotVerified, got {res.returncode}: {res.stderr}"
        dec = parse_json_stdout(res, "stop_unsupported_node")
        assert dec["allow_stop"] is True
        assert dec["outcome"] == "allow_not_verified"
        claims = dec.get("claims")
        assert claims is not None, "missing claims on StopGateDecision"
        assert claims["may_stop"]["state"] == "yes"
        assert claims["requested_checks_ran"]["state"] == "no"
        assert claims["requested_checks_passed"]["state"] == "unverified"
        assert claims["behavior_demonstrated"]["state"] == "unverified"
        assert claims["owner_objective_met"]["state"] == "unverified"

        tests_ev = find_eval(dec.get("claim_evaluations", []), "tests_passed")
        assert tests_ev["status"] == "blocked_missing_observation"
        assert tests_ev["supported"] is False

        gs = read_gate_state(d.ws)
        assert gs["total_clean_passes"] == 0
        assert gs["baseline_commit"] == base
        persisted = read_last_stop(d.ws)
        assert persisted["outcome"] == "allow_not_verified"
        return {"outcome": dec["outcome"], "claims_states": {k: v["state"] for k, v in claims.items()}}


def case_stop_unsupported_go_and_misc(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_go_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-go"])
        (d.ws / "calc.go").write_text(
            "package demo\n\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n",
            encoding="utf-8",
        )
        res = run_cc(
            binary,
            d.cfg,
            ["hook", "run-stop", "--root", str(d.ws), "--session-id", "s-go", "--format", "json"],
        )
        assert res.returncode == 0, f"expected exit 0, got {res.returncode}: {res.stderr}"
        dec = parse_json_stdout(res, "stop_unsupported_go")
        assert dec["outcome"] == "allow_not_verified"
        claims = dec["claims"]
        assert claims["may_stop"]["state"] == "yes"
        assert claims["requested_checks_ran"]["state"] == "no"
        assert claims["requested_checks_passed"]["state"] == "unverified"
        assert claims["behavior_demonstrated"]["state"] == "unverified"
        assert claims["owner_objective_met"]["state"] == "unverified"
        assert read_gate_state(d.ws)["baseline_commit"] == base
        persisted = read_last_stop(d.ws)
        assert persisted["claims"]["behavior_demonstrated"]["state"] == "unverified"
        return {"outcome": dec["outcome"], "go_rerun_status": dec["report"]["reruns"][0]["status"]}


def case_stop_retry_cap_failing_tests(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_python_repo(d.ws, failing=True)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-cap"])
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        # Attempt 1 -> SendBack (exit 2)
        r1 = run_cc(
            binary,
            d.cfg,
            [
                "hook", "run-stop", "--root", str(d.ws),
                "--max-retries", "1", "--session-id", "s-cap", "--format", "json",
            ],
        )
        assert r1.returncode == 2, f"expected exit 2 SendBack, got {r1.returncode}: {r1.stderr}"
        d1 = parse_json_stdout(r1, "retry_cap_1")
        assert d1["outcome"] == "send_back"
        assert d1["allow_stop"] is False
        assert d1["claims"]["may_stop"]["state"] == "no"
        assert d1["claims"]["requested_checks_ran"]["state"] == "yes"
        assert d1["claims"]["requested_checks_passed"]["state"] == "no"
        assert d1["claims"]["behavior_demonstrated"]["state"] == "no"
        assert d1["claims"]["owner_objective_met"]["state"] == "unverified"

        # Attempt 2 -> AllowRetryCapReached (exit 0) yet claims remain failing/unverified!
        r2 = run_cc(
            binary,
            d.cfg,
            [
                "hook", "run-stop", "--root", str(d.ws),
                "--max-retries", "1", "--session-id", "s-cap", "--format", "json",
            ],
        )
        assert r2.returncode == 0, f"expected exit 0 AllowRetryCapReached, got {r2.returncode}: {r2.stderr}"
        d2 = parse_json_stdout(r2, "retry_cap_2")
        assert d2["outcome"] == "allow_retry_cap_reached"
        assert d2["allow_stop"] is True
        c2 = d2["claims"]
        assert c2["may_stop"]["state"] == "yes"
        assert c2["requested_checks_ran"]["state"] == "yes"
        assert c2["requested_checks_passed"]["state"] == "no"
        assert c2["behavior_demonstrated"]["state"] == "no"
        assert c2["owner_objective_met"]["state"] == "unverified"
        tests_ev = find_eval(d2["claim_evaluations"], "tests_passed")
        assert tests_ev["status"] == "refuted"
        assert tests_ev["supported"] is False
        gs = read_gate_state(d.ws)
        assert gs["baseline_commit"] == base
        assert gs["total_clean_passes"] == 0
        return {"attempt1": d1["outcome"], "attempt2": d2["outcome"], "cap_claims": {k: v["state"] for k, v in c2.items()}}


def case_stop_retry_cap_blocked_sandbox(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_python_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-blk"])
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        env = {"CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL": "1"}
        r1 = run_cc(
            binary, d.cfg,
            ["hook", "run-stop", "--root", str(d.ws), "--max-retries", "1", "--session-id", "s-blk", "--format", "json"],
            extra_env=env,
        )
        assert r1.returncode == 2, f"expected exit 2 SendBack on blocked sandbox, got {r1.returncode}"
        r2 = run_cc(
            binary, d.cfg,
            ["hook", "run-stop", "--root", str(d.ws), "--max-retries", "1", "--session-id", "s-blk", "--format", "json"],
            extra_env=env,
        )
        assert r2.returncode == 0, f"expected exit 0 cap on blocked sandbox, got {r2.returncode}"
        d2 = parse_json_stdout(r2, "blocked_cap")
        assert d2["outcome"] == "allow_retry_cap_reached"
        c2 = d2["claims"]
        assert c2["may_stop"]["state"] == "yes"
        assert c2["requested_checks_ran"]["state"] == "no"
        assert c2["requested_checks_passed"]["state"] == "unverified"
        assert c2["behavior_demonstrated"]["state"] == "unverified"
        assert c2["owner_objective_met"]["state"] == "unverified"
        tests_ev = find_eval(d2["claim_evaluations"], "tests_passed")
        assert tests_ev["status"] == "blocked_missing_observation"
        assert tests_ev["supported"] is False
        assert read_gate_state(d.ws)["baseline_commit"] == base
        return {"outcome": d2["outcome"], "cap_claims": {k: v["state"] for k, v in c2.items()}}


def case_stop_clean_pass_skipped_ruff_coexists(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_python_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-skip-ruff"])
        # Modify README.md only -> ruff is skipped (no modified .py), pytest runs and passes.
        (d.ws / "README.md").write_text("# Demo updated\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            ["hook", "run-stop", "--root", str(d.ws), "--session-id", "s-skip-ruff", "--format", "json"],
        )
        assert res.returncode == 0, f"expected exit 0 AllowClean, got {res.returncode}: {res.stderr}"
        dec = parse_json_stdout(res, "skipped_ruff")
        assert dec["outcome"] == "allow_clean"
        assert dec["allow_stop"] is True
        ruff_runs = [r for r in dec["report"]["reruns"] if r["tool"] == "ruff"]
        assert len(ruff_runs) == 1 and ruff_runs[0]["status"] == "skipped"
        pytest_runs = [r for r in dec["report"]["reruns"] if r["tool"] == "pytest"]
        assert len(pytest_runs) == 1 and pytest_runs[0]["status"] == "passed"
        c = dec["claims"]
        assert c["may_stop"]["state"] == "yes"
        assert c["requested_checks_ran"]["state"] == "yes"
        assert c["requested_checks_passed"]["state"] == "yes"
        assert c["behavior_demonstrated"]["state"] == "yes"
        assert c["owner_objective_met"]["state"] == "unverified"
        owner_ev = find_eval(dec["claim_evaluations"], "owner_objective_met")
        assert owner_ev["status"] == "blocked_missing_observation"
        assert owner_ev["supported"] is False
        # Baseline advances on AllowClean
        assert read_gate_state(d.ws)["baseline_commit"] != base
        return {"outcome": dec["outcome"], "ruff_status": ruff_runs[0]["status"], "claims": {k: v["state"] for k, v in c.items()}}


def case_stop_clean_pass_owner_objective_stays_unverified(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-clean"])
        (d.ws / "app.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
            encoding="utf-8",
        )
        # Pipe Codex/Claude JSON hook payload on stdin in default text mode: stdout stays empty,
        # while .code-companion/last_stop_decision.json persists the full 5-answer record!
        res = run_cc(
            binary, d.cfg,
            ["hook", "run-stop", "--root", str(d.ws)],
            stdin_text='{"session_id":"s-clean","hook_event_name":"Stop"}',
        )
        assert res.returncode == 0, f"expected exit 0, got {res.returncode}: {res.stderr}"
        assert res.stdout == "", f"expected empty stdout for Codex JSON hook stdin, got {res.stdout!r}"
        assert "Verification passed" in res.stderr
        persisted = read_last_stop(d.ws)
        assert persisted["outcome"] == "allow_clean"
        c = persisted["claims"]
        assert c["may_stop"]["state"] == "yes"
        assert c["requested_checks_ran"]["state"] == "yes"
        assert c["requested_checks_passed"]["state"] == "yes"
        assert c["behavior_demonstrated"]["state"] == "yes"
        assert c["owner_objective_met"]["state"] == "unverified"
        owner_ev = find_eval(persisted["claim_evaluations"], "owner_objective_met")
        assert owner_ev["supported"] is False
        return {"stdout_empty": res.stdout == "", "claims": {k: v["state"] for k, v in c.items()}}


def case_stop_pr_claim_blocked_missing_observation(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_node_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-pr"])
        (d.ws / "app.js").write_text("exports.add = (a, b) => a + b;\n// note\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            [
                "hook", "run-stop", "--root", str(d.ws), "--session-id", "s-pr",
                "--pr-body", "All tests pass", "--format", "json",
            ],
        )
        # Note: in Node unsupported repo with PR claiming "All tests pass", claim_vs_actual_tests
        # emits a Critical mismatch (SendBack on attempt 1, AllowRetryCapReached on attempt 2)!
        # Let's verify BOTH: attempt 1 SendBack (exit 2) and attempt 2 AllowRetryCapReached (exit 0)
        # NEVER supply supported=true for pr_claim:tests_pass!
        assert res.returncode == 2, f"expected SendBack on contradicted PR claim, got {res.returncode}"
        # Now exhaust retry cap with max-retries=1 on a fresh session
        r1 = run_cc(
            binary, d.cfg,
            [
                "hook", "run-stop", "--root", str(d.ws), "--max-retries", "1", "--session-id", "s-pr2",
                "--pr-body", "All tests pass", "--format", "json",
            ],
        )
        assert r1.returncode == 2
        r2 = run_cc(
            binary, d.cfg,
            [
                "hook", "run-stop", "--root", str(d.ws), "--max-retries", "1", "--session-id", "s-pr2",
                "--pr-body", "All tests pass", "--format", "json",
            ],
        )
        assert r2.returncode == 0, f"expected exit 0 cap, got {r2.returncode}"
        dec = parse_json_stdout(r2, "stop_pr_claim")
        assert dec["outcome"] == "allow_retry_cap_reached"
        pr_ev = find_eval(dec["claim_evaluations"], "pr_claim:tests_pass")
        assert pr_ev["status"] == "blocked_missing_observation"
        assert pr_ev["supported"] is False
        assert dec["claims"]["may_stop"]["state"] == "yes"
        assert dec["claims"]["behavior_demonstrated"]["state"] == "unverified"
        return {"outcome": dec["outcome"], "pr_claim_status": pr_ev["status"]}


def case_stop_approved_baseline_failure_honest_claims(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_python_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-appr"])
        # Change behavior & update test intentionally, then approve via real PTY `hook approve-tests`.
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return 42\n", encoding="utf-8")
        (d.ws / "tests" / "test_app.py").write_text(
            "from app import add\n\n\ndef test_add():\n    assert add(2, 3) == 42\n",
            encoding="utf-8",
        )
        arc, aout = run_cc_pty_approve(binary, d.cfg, d.ws, base)
        assert arc == 0, f"approve-tests failed rc={arc}: {aout}"

        res = run_cc(
            binary, d.cfg,
            ["hook", "run-stop", "--root", str(d.ws), "--session-id", "s-appr", "--format", "json"],
        )
        assert res.returncode == 0, f"expected exit 0 AllowClean for approved test diff, got {res.returncode}: {res.stderr}"
        dec = parse_json_stdout(res, "approved_baseline")
        assert dec["outcome"] == "allow_clean"
        assert dec["claims"]["may_stop"]["state"] == "yes"
        assert dec["claims"]["requested_checks_passed"]["state"] == "no"
        assert dec["claims"]["owner_objective_met"]["state"] == "unverified"
        base_ev = find_eval(dec["claim_evaluations"], "original_baseline_tests_passed")
        assert base_ev["status"] == "refuted"
        assert base_ev["supported"] is False
        return {"outcome": dec["outcome"], "baseline_eval": base_ev["status"]}


# ---------------------------------------------------------------------------
# Group 2: static_only (6 cases) -> targeted exclusively by no-static-only-guard
# ---------------------------------------------------------------------------

def case_verify_no_tests_flag_clean_diff(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--no-tests", "--format", "json"])
        assert res.returncode == 0, f"expected exit 0, got {res.returncode}: {res.stderr}"
        rep = parse_json_stdout(res, "verify_no_tests")
        assert rep["passed"] is True
        assert rep["deep_check_mode"] == "never"
        c = rep.get("claims")
        assert c is not None
        assert c["may_stop"]["state"] == "unverified"
        assert c["requested_checks_ran"]["state"] == "yes"
        assert c["requested_checks_ran"]["scope"] == "static_only"
        assert c["requested_checks_passed"]["state"] == "yes"
        assert c["requested_checks_passed"]["scope"] == "static_only"
        assert c["behavior_demonstrated"]["state"] == "unverified"
        assert c["owner_objective_met"]["state"] == "unverified"
        tests_ev = find_eval(rep["claim_evaluations"], "tests_passed")
        assert tests_ev["status"] == "blocked_missing_observation"
        assert tests_ev["supported"] is False

        md = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--no-tests", "--format", "markdown"])
        assert md.returncode == 0
        assert "All verification checks passed" not in md.stdout
        assert "behavior unverified" in md.stdout.lower()
        return {"claims": {k: v["state"] for k, v in c.items()}, "md_honest": True}


def case_verify_default_mode_never_static_only(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--format", "json"])
        assert res.returncode == 0
        rep = parse_json_stdout(res, "verify_default_never")
        assert rep["passed"] is True
        assert rep["deep_check_mode"] == "never"
        c = rep["claims"]
        assert c["behavior_demonstrated"]["state"] == "unverified"
        assert c["owner_objective_met"]["state"] == "unverified"
        assert find_eval(rep["claim_evaluations"], "tests_passed")["status"] == "blocked_missing_observation"
        return {"deep_check_mode": rep["deep_check_mode"], "behavior": c["behavior_demonstrated"]["state"]}


def case_verify_auto_skipped_no_test_changes(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests-mode", "auto", "--format", "json"],
        )
        assert res.returncode == 0
        rep = parse_json_stdout(res, "verify_auto_skipped")
        assert rep["passed"] is True
        assert rep["deep_check_mode"] == "auto_skipped"
        c = rep["claims"]
        assert c["requested_checks_ran"]["scope"] == "static_only_auto_skipped"
        assert c["behavior_demonstrated"]["state"] == "unverified"
        assert c["owner_objective_met"]["state"] == "unverified"
        assert find_eval(rep["claim_evaluations"], "tests_passed")["status"] == "blocked_missing_observation"

        md = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests-mode", "auto", "--format", "markdown"],
        )
        assert md.returncode == 0
        assert "All verification checks passed" not in md.stdout
        return {"deep_check_mode": rep["deep_check_mode"], "behavior": c["behavior_demonstrated"]["state"]}


def case_verify_no_tests_blocks_pr_tests_pass_claim(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--no-tests", "--pr-body", "All tests pass", "--format", "json"],
        )
        # Process still exits 0 (preserving static-only exit semantics), yet claim is BLOCKED!
        assert res.returncode == 0, f"expected exit 0, got {res.returncode}: {res.stderr}"
        rep = parse_json_stdout(res, "verify_no_tests_pr_claim")
        assert rep["passed"] is True
        assert rep["overall_status"] == "warn"
        pr_ev = find_eval(rep["claim_evaluations"], "pr_claim:tests_pass")
        assert pr_ev["status"] == "blocked_missing_observation"
        assert pr_ev["supported"] is False
        assert pr_ev["missing_observations"]
        rerun_chk = next(c for c in rep["checks"] if c["id"] == "independent_rerun")
        assert any(f["rule"] == "claim_unverified_missing_observation" for f in rerun_chk["findings"])
        assert rep["claims"]["behavior_demonstrated"]["state"] == "unverified"
        return {"exit_code": res.returncode, "overall_status": rep["overall_status"], "pr_claim": pr_ev["status"]}


def case_verify_auto_skipped_blocks_pr_lint_and_tests_claims(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            [
                "verify", "--root", str(d.ws), "--run-tests-mode", "auto",
                "--pr-body", "All tests pass and ruff clean", "--format", "json",
            ],
        )
        assert res.returncode == 0
        rep = parse_json_stdout(res, "verify_auto_pr_claims")
        t_ev = find_eval(rep["claim_evaluations"], "pr_claim:tests_pass")
        l_ev = find_eval(rep["claim_evaluations"], "pr_claim:lint_clean")
        assert t_ev["status"] == "blocked_missing_observation" and t_ev["supported"] is False
        assert l_ev["status"] == "blocked_missing_observation" and l_ev["supported"] is False
        assert rep["claims"]["behavior_demonstrated"]["state"] == "unverified"
        return {"tests_claim": t_ev["status"], "lint_claim": l_ev["status"]}


def case_hook_run_stop_no_run_tests_static_only(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-notest"])
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            ["hook", "run-stop", "--no-run-tests", "--root", str(d.ws), "--session-id", "s-notest", "--format", "json"],
        )
        assert res.returncode == 0, f"expected exit 0, got {res.returncode}: {res.stderr}"
        dec = parse_json_stdout(res, "stop_no_run_tests")
        assert dec["outcome"] == "allow_clean"
        assert dec["allow_stop"] is True
        assert "Verification passed" in dec["message"]
        assert "behavior unverified" in dec["message"].lower()
        c = dec["claims"]
        assert c["may_stop"]["state"] == "yes"
        assert c["requested_checks_ran"]["state"] == "yes"
        assert c["requested_checks_ran"]["scope"] == "static_only"
        assert c["requested_checks_passed"]["state"] == "yes"
        assert c["behavior_demonstrated"]["state"] == "unverified"
        assert c["owner_objective_met"]["state"] == "unverified"
        assert find_eval(dec["claim_evaluations"], "tests_passed")["status"] == "blocked_missing_observation"
        return {"outcome": dec["outcome"], "claims": {k: v["state"] for k, v in c.items()}}


# ---------------------------------------------------------------------------
# Group 3: invalidation_drift (10 cases) -> targeted exclusively by no-invalidation-guard
# ---------------------------------------------------------------------------

def _make_drift_repo(ws: Path) -> str:
    init_git(ws)
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    (ws / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
        encoding="utf-8",
    )
    (ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (ws / "tests" / "test_app.py").write_text(
        "import time\n"
        "from pathlib import Path\n"
        "from app import add\n\n\n"
        "def test_add_with_barrier():\n"
        "    assert add(2, 2) == 4\n"
        "    cache = Path('.pytest_cache')\n"
        "    cache.mkdir(exist_ok=True)\n"
        "    (cache / 'drift_ready').write_text('ready\\n', encoding='utf-8')\n"
        "    done = cache / 'drift_done'\n"
        "    deadline = time.monotonic() + 10.0\n"
        "    while time.monotonic() < deadline:\n"
        "        if done.exists():\n"
        "            break\n"
        "        time.sleep(0.02)\n"
        "    assert done.exists(), 'host did not trigger concurrent drift'\n",
        encoding="utf-8",
    )
    return commit_all(ws, "baseline drift")


def _run_with_concurrent_drift(
    binary: Path, cfg: Path, ws: Path, args: list[str]
) -> tuple[int, str, str, bool]:
    env = os.environ.copy()
    env["CODE_COMPANION_CONFIG_DIR"] = str(cfg)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.Popen(
        [str(binary), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    ready = ws / ".pytest_cache" / "drift_ready"
    done = ws / ".pytest_cache" / "drift_done"
    mutated = False
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if ready.exists():
            # Mutate app.py to broken code AFTER pytest already asserted add(2,2)==4!
            (ws / "app.py").write_text(
                "def add(a: int, b: int) -> int:\n    return 999\n",
                encoding="utf-8",
            )
            done.write_text("done\n", encoding="utf-8")
            mutated = True
            break
        if proc.poll() is not None:
            break
        time.sleep(0.02)
    stdout, stderr = proc.communicate(timeout=45)
    return proc.returncode, stdout, stderr, mutated


def case_drift_source_mutated_during_passing_pytest(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _make_drift_repo(d.ws)
        rc, stdout, stderr, mutated = _run_with_concurrent_drift(
            binary, d.cfg, d.ws,
            ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"],
        )
        assert mutated, f"concurrent drift barrier never fired (rc={rc}, stderr={stderr[:200]})"
        assert rc == 1, f"expected exit 1 on concurrent tree drift, got {rc}"
        rep = json.loads(stdout)
        assert rep["passed"] is False
        ev = rep.get("evidence")
        assert ev is not None, "missing evidence on drifted report"
        assert ev["tree_changed_during_run"] is True
        assert "app.py" in ev["drifted_paths"]
        assert ev["pre_run_manifest_sha256"] != ev["post_run_manifest_sha256"]
        assert ev["validity"] == "invalidated_tree_changed"
        assert ev["certifies_post_run_state"] is False
        c = rep["claims"]
        assert c["requested_checks_ran"]["state"] == "unverified"
        assert c["requested_checks_passed"]["state"] == "unverified"
        assert c["behavior_demonstrated"]["state"] == "unverified"
        assert c["owner_objective_met"]["state"] == "unverified"
        assert find_eval(rep["claim_evaluations"], "tests_passed")["status"] == "invalidated"
        rerun_chk = next(x for x in rep["checks"] if x["id"] == "independent_rerun")
        assert any(f["rule"] == "candidate_tree_changed_during_run" for f in rerun_chk["findings"])
        return {"exit_code": rc, "drifted_paths": ev["drifted_paths"], "validity": ev["validity"]}


def case_drift_blocks_stop_gate_and_baseline_advance(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = _make_drift_repo(d.ws)
        run_cc(binary, d.cfg, ["hook", "session-start", "--root", str(d.ws), "--session-id", "s-drift"])
        rc, stdout, stderr, mutated = _run_with_concurrent_drift(
            binary, d.cfg, d.ws,
            ["hook", "run-stop", "--root", str(d.ws), "--session-id", "s-drift", "--format", "json"],
        )
        assert mutated, f"drift barrier did not fire on hook run-stop (rc={rc}, stderr={stderr[:200]})"
        assert rc == 2, f"expected SendBack (exit 2) on concurrent drift, got {rc}: {stderr[:200]}"
        dec = json.loads(stdout)
        assert dec["outcome"] == "send_back"
        assert dec["allow_stop"] is False
        assert dec["claims"]["may_stop"]["state"] == "no"
        assert dec["claims"]["behavior_demonstrated"]["state"] == "unverified"
        assert dec["report"]["evidence"]["tree_changed_during_run"] is True
        assert read_gate_state(d.ws)["baseline_commit"] == base
        return {"exit_code": rc, "outcome": dec["outcome"]}


def _setup_valid_record(binary: Path, d: DisposableWorkspace) -> tuple[str, Path]:
    base = make_python_repo(d.ws)
    res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
    assert res.returncode == 0, f"baseline verify failed: {res.stderr}"
    rec_path = d.root / "r1.json"
    rec_path.write_text(res.stdout, encoding="utf-8")
    return base, rec_path


def case_invalidate_unchanged_valid_then_invalid_on_mutation(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        c_same = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert c_same.returncode == 0, f"expected exit 0 on unchanged record, got {c_same.returncode}: {c_same.stderr}"
        j_same = parse_json_stdout(c_same, "unchanged_check_record")
        assert j_same["prior_record_valid"] is True
        assert j_same["is_historical_evidence"] is True
        assert j_same["changed_inputs"] == []
        assert j_same["invalidated_reruns"] == []

        # Now mutate 1 byte -> must invalidate!
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")
        c_mut = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert c_mut.returncode == 1, f"expected exit 1 after mutation, got {c_mut.returncode}"
        j_mut = parse_json_stdout(c_mut, "mutated_check_record")
        assert j_mut["prior_record_valid"] is False
        assert j_mut["is_historical_evidence"] is True
        return {"unchanged_valid": j_same["prior_record_valid"], "mutated_valid": j_mut["prior_record_valid"]}


def case_invalidate_on_source_change(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 1\n", encoding="utf-8")
        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert res.returncode == 1
        inv = parse_json_stdout(res, "inv_source")
        assert inv["prior_record_valid"] is False
        dims = {c["dimension"] for c in inv["changed_inputs"]}
        assert "candidate_manifest" in dims
        assert "pytest" in inv["invalidated_reruns"]
        assert "behavior_demonstrated" in inv["invalidated_claims"]
        return {"dims": sorted(dims), "invalidated_reruns": inv["invalidated_reruns"]}


def case_invalidate_on_test_and_expectations_change(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        (d.ws / "tests" / "test_app.py").write_text(
            "from app import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n    assert add(0, 0) == 0\n",
            encoding="utf-8",
        )
        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert res.returncode == 1
        inv = parse_json_stdout(res, "inv_test")
        assert inv["prior_record_valid"] is False
        dims = {c["dimension"] for c in inv["changed_inputs"]}
        assert {"test_content", "expectations"}.issubset(dims)
        assert "fake_green" in inv["invalidated_checks"]
        assert "pytest" in inv["invalidated_reruns"]
        return {"dims": sorted(dims)}


def case_invalidate_on_fixture_change(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        (d.ws / "tests" / "fixtures" / "sample.json").write_text(
            '{"a": 10, "b": 20, "expected": 30}\n',
            encoding="utf-8",
        )
        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert res.returncode == 1
        inv = parse_json_stdout(res, "inv_fixture")
        assert inv["prior_record_valid"] is False
        dims = {c["dimension"] for c in inv["changed_inputs"]}
        assert "fixtures" in dims
        assert "pytest" in inv["invalidated_reruns"]
        assert "behavior_demonstrated" in inv["invalidated_claims"]
        return {"dims": sorted(dims)}


def case_invalidate_on_dependency_change(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        (d.ws / "requirements.txt").write_text("pytest==9.2.0\n", encoding="utf-8")
        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert res.returncode == 1
        inv = parse_json_stdout(res, "inv_dep")
        assert inv["prior_record_valid"] is False
        dims = {c["dimension"] for c in inv["changed_inputs"]}
        assert "resolved_dependencies" in dims
        assert "new_dependencies" in inv["invalidated_checks"]
        assert "pytest" in inv["invalidated_reruns"]
        return {"dims": sorted(dims)}


def case_invalidate_on_baseline_change(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base1, rec = _setup_valid_record(binary, d)
        # Create a second commit and compare with --base base1 vs new HEAD
        (d.ws / "README.md").write_text("# Demo v2\n", encoding="utf-8")
        base2 = commit_all(d.ws, "second commit")
        assert base1 != base2
        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--base", base2, "--check-record", str(rec), "--format", "json"],
        )
        assert res.returncode == 1
        inv = parse_json_stdout(res, "inv_baseline")
        assert inv["prior_record_valid"] is False
        dims = {c["dimension"] for c in inv["changed_inputs"]}
        assert "baseline" in dims
        return {"dims": sorted(dims)}


def case_invalidate_on_isolation_policy_or_env_change(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        # 1. Isolation policy toggle: --allow-network
        r_iso = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--allow-network", "--check-record", str(rec), "--format", "json"],
        )
        assert r_iso.returncode == 1
        inv_iso = parse_json_stdout(r_iso, "inv_iso")
        assert inv_iso["prior_record_valid"] is False
        iso_dims = {c["dimension"] for c in inv_iso["changed_inputs"]}
        assert "isolation_policy" in iso_dims

        # 2. Relevant non-sensitive environment change: prepend scratch bin dir to PATH
        extra_bin = d.root / "alt_bin"
        extra_bin.mkdir(exist_ok=True)
        r_env = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
            extra_env={"PATH": f"{extra_bin}:{os.environ.get('PATH', '')}"},
        )
        assert r_env.returncode == 1
        inv_env = parse_json_stdout(r_env, "inv_env")
        assert inv_env["prior_record_valid"] is False
        env_dims = {c["dimension"] for c in inv_env["changed_inputs"]}
        assert "environment" in env_dims
        return {"iso_dims": sorted(iso_dims), "env_dims": sorted(env_dims)}


def case_invalidate_widens_on_unknown_dependency_boundary(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        _, rec = _setup_valid_record(binary, d)
        # Add an arbitrary unclassified file whose dependency boundary with tests is unknown!
        (d.ws / "notes").mkdir(exist_ok=True)
        (d.ws / "notes" / "runtime.cfg").write_text("feature=experimental\n", encoding="utf-8")
        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--check-record", str(rec), "--format", "json"],
        )
        assert res.returncode == 1
        inv = parse_json_stdout(res, "inv_widen")
        assert inv["prior_record_valid"] is False
        assert inv["dependency_boundary_known"] is False
        assert inv["invalidation_widened"] is True
        # Widened invalidation must invalidate ALL 6 checks, ALL reruns, and behavioral claims!
        assert len(inv["invalidated_checks"]) == 6
        assert inv["valid_remaining_checks"] == []
        assert "pytest" in inv["invalidated_reruns"]
        assert "behavior_demonstrated" in inv["invalidated_claims"]
        return {"widened": inv["invalidation_widened"], "invalidated_checks": len(inv["invalidated_checks"])}


# ---------------------------------------------------------------------------
# Group 4: evidence_manifest (6 cases) -> targeted exclusively by no-evidence-manifest-guard
# ---------------------------------------------------------------------------

def case_evidence_full_python_run_all_fields_bound(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        base = make_python_repo(d.ws)
        (d.ws / "app.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef inc(x: int) -> int:\n    return x + 1\n",
            encoding="utf-8",
        )
        res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
        assert res.returncode == 0, f"expected exit 0, got {res.returncode}: {res.stderr}"
        rep = parse_json_stdout(res, "evidence_full_py")

        ev = rep.get("evidence")
        assert ev is not None, "missing report.evidence"
        assert_no_home_leak(ev, "report.evidence")

        # 1. Exact candidate manifest & file identities
        cm = ev["candidate_manifest"]
        assert cm["file_count"] >= 5
        assert len(cm["files"]) == cm["file_count"]
        app_rec = next(f for f in cm["files"] if f["path"] == "app.py")
        assert app_rec["dev"] is not None and app_rec["ino"] is not None
        assert app_rec["size_bytes"] > 0 and len(app_rec["content_sha256"]) == 64

        # 2. Baseline
        assert ev["baseline"]["effective_base_rev"] == base
        assert ev["baseline"]["baseline_available"] is True
        assert len(ev["baseline"]["diff_sha256"]) == 64

        # 3. Test content, expectations, resolved dependencies, fixtures
        assert any(f["path"] == "tests/test_app.py" for f in ev["test_content"]["test_files"])
        assert any(f["path"] == "pyproject.toml" for f in ev["expectations"]["test_config_files"])
        assert any(f["path"] == "requirements.txt" for f in ev["resolved_dependencies"]["manifests_and_lockfiles"])
        assert any(f["path"] == "tests/fixtures/sample.json" for f in ev["fixtures"]["fixture_files"])

        # 4. Toolchain, environment, isolation policy, observer, timing, coverage
        tool_names = {t["tool"] for t in ev["toolchain"]["tools"]}
        assert {"git", "python3", "pytest"}.issubset(tool_names)
        assert ev["environment"]["env_mode"] == "scrubbed_allowlist"
        assert len(ev["environment"]["present_keys"]) > 0
        assert ev["isolation_policy"]["sandbox_requested"] is True
        assert ev["isolation_policy"]["sandbox_enforced"] is True
        assert ev["isolation_policy"]["sandbox_backend"] == "bwrap"
        assert ev["observer"]["observer_kind"] == "cc_verify_cli"
        assert "in-toto" in ev["observer"]["non_conformance_note"]
        assert "SLSA" in ev["observer"]["non_conformance_note"]
        assert ev["timing"]["started_at"] and ev["timing"]["finished_at"]
        unav_names = {u["input"] for u in ev["coverage"]["unavailable_inputs"]}
        assert "dependency_lockfile" in unav_names
        assert "independent_owner_confirmation" in unav_names

        # 5. Per-rerun RerunEvidence bound on pytest
        pytest_run = next(r for r in rep["reruns"] if r["tool"] == "pytest")
        rev = pytest_run.get("evidence")
        assert rev is not None, "missing RerunResult.evidence on pytest"
        assert_no_home_leak(rev, "pytest.evidence")
        assert rev["role"] == "current_tests"
        assert rev["pre_run_manifest_sha256"] == cm["manifest_sha256"]
        assert rev["command"]["program"] == "pytest"
        assert rev["runner"]["available"] is True and rev["runner"]["binary_sha256"] is not None
        assert rev["observed_outputs"]["exit_code"] == 0
        assert rev["observed_outputs"]["stdout_sha256"] is not None
        assert rev["isolation_policy"]["sandbox_enforced"] is True

        # 6. Check accounting bound
        acct = rep.get("check_accounting")
        assert acct is not None and acct["candidate_manifest_sha256"] == cm["manifest_sha256"]
        assert "pytest" in acct["completed"] and "pytest" in acct["passed"]
        return {"files_bound": cm["file_count"], "tools": sorted(tool_names)}


def case_evidence_baseline_test_content_and_tamper_bound(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        orig_test_sha = hashlib.sha256((d.ws / "tests" / "test_app.py").read_bytes()).hexdigest()
        # Break app.py AND weaken tests/test_app.py
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return 999\n", encoding="utf-8")
        (d.ws / "tests" / "test_app.py").write_text(
            "from app import add\n\n\ndef test_add():\n    assert add(2, 3) == 999\n",
            encoding="utf-8",
        )
        new_test_sha = hashlib.sha256((d.ws / "tests" / "test_app.py").read_bytes()).hexdigest()
        assert orig_test_sha != new_test_sha

        res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
        assert res.returncode == 1
        rep = parse_json_stdout(res, "evidence_baseline_tamper")
        ev = rep["evidence"]
        base_files = ev["test_content"].get("baseline_test_files", [])
        assert any(f["path"] == "tests/test_app.py" and f["content_sha256"] == orig_test_sha for f in base_files)
        base_run = next(r for r in rep["reruns"] if r["tool"] == "pytest (baseline)")
        assert base_run["status"] == "failed"
        bev = base_run.get("evidence")
        assert bev is not None and bev["role"] == "baseline_tests"
        assert any(f["content_sha256"] == orig_test_sha for f in bev["test_content"]["baseline_test_files"])
        acct = rep["check_accounting"]
        assert acct is not None
        assert "pytest (baseline)" in acct["required"]
        assert "pytest (baseline)" in acct["failed"]
        return {"orig_sha_prefix": orig_test_sha[:12], "baseline_failed": True}


def case_evidence_secrets_never_leaked_in_manifest_or_env(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        secret_file_val = "SUPER_SECRET_FILE_VALUE_STOP_EV_999"
        secret_env_val = "sk-secret-ambient-stop-ev-888"
        (d.ws / ".env").write_text(f"API_KEY={secret_file_val}\n", encoding="utf-8")

        res = run_cc(
            binary, d.cfg,
            ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"],
            extra_env={"OPENAI_API_KEY": secret_env_val},
        )
        assert res.returncode == 0, res.stderr
        assert secret_file_val not in res.stdout and secret_file_val not in res.stderr
        assert secret_env_val not in res.stdout and secret_env_val not in res.stderr
        assert "CC_CANARY_" not in res.stdout
        rep = parse_json_stdout(res, "evidence_secrets")
        ev = rep["evidence"]
        cm = ev["candidate_manifest"]
        assert ".env" in cm["redacted_secret_paths"]
        env_rec = next(f for f in cm["files"] if f["path"] == ".env")
        assert env_rec["redacted"] is True and env_rec["content_sha256"] is None
        assert ev["isolation_policy"]["decoy_secret_files_masked"] >= 1
        assert "OPENAI_API_KEY" not in ev["environment"]["present_keys"]
        return {"redacted_paths": cm["redacted_secret_paths"], "decoys_masked": ev["isolation_policy"]["decoy_secret_files_masked"]}


def case_evidence_unavailable_inputs_and_unreadable_file(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        unreadable = d.ws / "locked_input.txt"
        unreadable.write_text("cannot read me\n", encoding="utf-8")
        os.chmod(unreadable, 0o000)
        outside = d.root / "outside_target.txt"
        outside.write_text("outside\n", encoding="utf-8")
        (d.ws / "escape_link.txt").symlink_to(outside)

        res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
        assert res.returncode == 0, res.stderr
        rep = parse_json_stdout(res, "evidence_unavailable")
        ev = rep["evidence"]
        omitted = ev["candidate_manifest"]["unreadable_or_omitted"]
        omitted_paths = {u["input"] for u in omitted}
        assert "locked_input.txt" in omitted_paths, f"missing unreadable file in {omitted}"
        assert "escape_link.txt" in omitted_paths, f"missing outside symlink in {omitted}"
        unav_inputs = {u["input"] for u in ev["coverage"]["unavailable_inputs"]}
        assert {"locked_input.txt", "escape_link.txt", "dependency_lockfile", "independent_owner_confirmation"}.issubset(unav_inputs)
        return {"omitted_count": len(omitted), "unavailable_count": len(unav_inputs)}


def case_evidence_per_candidate_accounting_exact_buckets(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_python_repo(d.ws)
        # Candidate A: README-only change -> ruff skipped, pytest passed
        (d.ws / "README.md").write_text("# A\n", encoding="utf-8")
        r_a = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
        assert r_a.returncode == 0
        j_a = parse_json_stdout(r_a, "acct_A")
        acct_a = j_a.get("check_accounting")
        assert acct_a is not None
        sha_a = acct_a["candidate_manifest_sha256"]
        assert sha_a == j_a["evidence"]["candidate_manifest"]["manifest_sha256"]
        assert any(s["name"] == "ruff" and s["status"] == "skipped" for s in acct_a["skipped"])
        assert "pytest" in acct_a["completed"] and "pytest" in acct_a["passed"]

        # Candidate B: break test -> distinct manifest SHA, pytest in failed
        (d.ws / "app.py").write_text("def add(a: int, b: int) -> int:\n    return 0\n", encoding="utf-8")
        r_b = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
        assert r_b.returncode == 1
        j_b = parse_json_stdout(r_b, "acct_B")
        acct_b = j_b["check_accounting"]
        sha_b = acct_b["candidate_manifest_sha256"]
        assert sha_b != sha_a
        assert "pytest" in acct_b["failed"] and "pytest" not in acct_b["passed"]

    # Candidate C: Node unsupported -> node in unavailable
    with DisposableWorkspace() as d2:
        make_node_repo(d2.ws)
        r_c = run_cc(binary, d2.cfg, ["verify", "--root", str(d2.ws), "--run-tests", "--format", "json"])
        assert r_c.returncode == 1
        j_c = parse_json_stdout(r_c, "acct_C")
        acct_c = j_c["check_accounting"]
        assert any(u["name"] == "node" and u["status"] == "unsupported" for u in acct_c["unavailable"])
        assert "node" not in acct_c["completed"]
    return {"sha_distinct": sha_a != sha_b}


def case_evidence_rust_cargo_project_lockfile_and_toolchain(binary: Path) -> dict:
    with DisposableWorkspace() as d:
        make_rust_repo(d.ws)
        (d.ws / "src" / "lib.rs").write_text(
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn sub(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
            encoding="utf-8",
        )
        res = run_cc(binary, d.cfg, ["verify", "--root", str(d.ws), "--run-tests", "--format", "json"])
        assert res.returncode == 0, f"expected exit 0 for tiny Rust crate, got {res.returncode}: {res.stderr}"
        rep = parse_json_stdout(res, "evidence_rust")
        ev = rep["evidence"]
        assert_no_home_leak(ev, "rust.evidence")
        assert ev["tree_changed_during_run"] is False
        assert ev["resolved_dependencies"]["fully_locked"] is True
        assert any(f["path"] == "Cargo.lock" for f in ev["resolved_dependencies"]["manifests_and_lockfiles"])
        tool_names = {t["tool"] for t in ev["toolchain"]["tools"] if t["available"]}
        assert {"cargo", "rustc", "git"}.issubset(tool_names)
        cargo_run = next(r for r in rep["reruns"] if r["tool"] == "cargo")
        assert cargo_run["status"] == "passed"
        assert cargo_run["evidence"] is not None
        assert cargo_run["evidence"]["runner"]["tool"] == "cargo"
        assert cargo_run["evidence"]["observed_outputs"]["exit_code"] == 0
        assert rep["claims"]["behavior_demonstrated"]["state"] == "yes"
        assert rep["claims"]["owner_objective_met"]["state"] == "unverified"
        return {"fully_locked": True, "tools": sorted(tool_names)}


# ---------------------------------------------------------------------------
# Case Registry & Runner
# ---------------------------------------------------------------------------

CASES: list[tuple[str, str, callable, str]] = [
    # Group 1: stop_claims (8)
    ("stop_unsupported_node_allow_not_verified", "stop_claims", case_stop_unsupported_node_allow_not_verified,
     "AllowNotVerified permits stop (exit 0) without advancing baseline while blocking positive test/behavior/owner claims"),
    ("stop_unsupported_go_and_misc", "stop_claims", case_stop_unsupported_go_and_misc,
     "Go unsupported runner returns AllowNotVerified with unverified claims and persisted last_stop_decision.json"),
    ("stop_retry_cap_failing_tests", "stop_claims", case_stop_retry_cap_failing_tests,
     "Retry cap allows stop (exit 0) while preserving requested_checks_passed=no and behavior_demonstrated=no"),
    ("stop_retry_cap_blocked_sandbox", "stop_claims", case_stop_retry_cap_blocked_sandbox,
     "Blocked sandbox hitting retry cap allows stop while recording requested_checks_ran=no and behavior_demonstrated=unverified"),
    ("stop_clean_pass_skipped_ruff_coexists", "stop_claims", case_stop_clean_pass_skipped_ruff_coexists,
     "Skipped ruff coexists with AllowClean when pytest passes, while owner_objective_met stays unverified"),
    ("stop_clean_pass_owner_objective_stays_unverified", "stop_claims", case_stop_clean_pass_owner_objective_stays_unverified,
     "Clean hook run-stop with Codex JSON stdin keeps stdout empty, persists last_stop_decision.json, and keeps owner_objective_met=unverified"),
    ("stop_pr_claim_blocked_missing_observation", "stop_claims", case_stop_pr_claim_blocked_missing_observation,
     "PR 'All tests pass' claim stays blocked_missing_observation even when stop hook exits 0 at cap"),
    ("stop_approved_baseline_failure_honest_claims", "stop_claims", case_stop_approved_baseline_failure_honest_claims,
     "Human-approved test diff permits stop while truthfully recording original_baseline_tests_passed=refuted"),
    # Group 2: static_only (6)
    ("verify_no_tests_flag_clean_diff", "static_only", case_verify_no_tests_flag_clean_diff,
     "verify --no-tests exits 0 with static_only scope, behavior_demonstrated=unverified, and honest Markdown verdict"),
    ("verify_default_mode_never_static_only", "static_only", case_verify_default_mode_never_static_only,
     "Default verify (RunTestsMode::Never) never supplies behavior_demonstrated=yes or tests_passed=supported"),
    ("verify_auto_skipped_no_test_changes", "static_only", case_verify_auto_skipped_no_test_changes,
     "verify --run-tests-mode auto (auto_skipped) keeps behavior_demonstrated=unverified and avoids false Markdown pass verdict"),
    ("verify_no_tests_blocks_pr_tests_pass_claim", "static_only", case_verify_no_tests_blocks_pr_tests_pass_claim,
     "verify --no-tests --pr-body 'All tests pass' exits 0 yet blocks pr_claim:tests_pass with missing_observation"),
    ("verify_auto_skipped_blocks_pr_lint_and_tests_claims", "static_only", case_verify_auto_skipped_blocks_pr_lint_and_tests_claims,
     "verify --run-tests-mode auto (auto_skipped) blocks both pr_claim:tests_pass and pr_claim:lint_clean"),
    ("hook_run_stop_no_run_tests_static_only", "static_only", case_hook_run_stop_no_run_tests_static_only,
     "hook run-stop --no-run-tests preserves AllowClean exit 0 while keeping behavior_demonstrated=unverified"),
    # Group 3: invalidation_drift (10)
    ("drift_source_mutated_during_passing_pytest", "invalidation_drift", case_drift_source_mutated_during_passing_pytest,
     "Concurrent app.py mutation during passing pytest invalidates the run and refuses to certify the later state"),
    ("drift_blocks_stop_gate_and_baseline_advance", "invalidation_drift", case_drift_blocks_stop_gate_and_baseline_advance,
     "Concurrent tree mutation during hook run-stop sends back (exit 2) and refuses baseline advancement"),
    ("invalidate_unchanged_valid_then_invalid_on_mutation", "invalidation_drift", case_invalidate_unchanged_valid_then_invalid_on_mutation,
     "--check-record accepts unchanged inputs as historical evidence and invalidates after 1-byte source change"),
    ("invalidate_on_source_change", "invalidation_drift", case_invalidate_on_source_change,
     "Source file edit invalidates candidate_manifest, pytest rerun, and behavior_demonstrated"),
    ("invalidate_on_test_and_expectations_change", "invalidation_drift", case_invalidate_on_test_and_expectations_change,
     "Test file edit invalidates test_content, expectations, fake_green, and pytest rerun"),
    ("invalidate_on_fixture_change", "invalidation_drift", case_invalidate_on_fixture_change,
     "Fixture file edit invalidates fixtures, pytest rerun, and behavior_demonstrated"),
    ("invalidate_on_dependency_change", "invalidation_drift", case_invalidate_on_dependency_change,
     "Dependency manifest edit invalidates resolved_dependencies, new_dependencies, and pytest rerun"),
    ("invalidate_on_baseline_change", "invalidation_drift", case_invalidate_on_baseline_change,
     "Baseline revision change invalidates baseline and diff checks"),
    ("invalidate_on_isolation_policy_or_env_change", "invalidation_drift", case_invalidate_on_isolation_policy_or_env_change,
     "Toggling --allow-network or changing PATH invalidates isolation_policy / environment"),
    ("invalidate_widens_on_unknown_dependency_boundary", "invalidation_drift", case_invalidate_widens_on_unknown_dependency_boundary,
     "Editing an unclassified file with unknown dependency boundary widens invalidation to all checks and reruns"),
    # Group 4: evidence_manifest (6)
    ("evidence_full_python_run_all_fields_bound", "evidence_manifest", case_evidence_full_python_run_all_fields_bound,
     "Python run binds candidate manifest, file identities, baseline, tests, expectations, toolchain, deps, fixtures, env, isolation, observer, timing, coverage, and per-rerun evidence"),
    ("evidence_baseline_test_content_and_tamper_bound", "evidence_manifest", case_evidence_baseline_test_content_and_tamper_bound,
     "Modified test run binds exact baseline test content SHA-256 separately from current tests"),
    ("evidence_secrets_never_leaked_in_manifest_or_env", "evidence_manifest", case_evidence_secrets_never_leaked_in_manifest_or_env,
     "Protected .env and ambient API keys are redacted and never appear anywhere in verification evidence or outputs"),
    ("evidence_unavailable_inputs_and_unreadable_file", "evidence_manifest", case_evidence_unavailable_inputs_and_unreadable_file,
     "Unreadable chmod-0000 file, escaping symlink, missing lockfile, and missing owner confirmation are explicitly documented as unavailable inputs"),
    ("evidence_per_candidate_accounting_exact_buckets", "evidence_manifest", case_evidence_per_candidate_accounting_exact_buckets,
     "Per-candidate check accounting separates required, attempted, completed, passed, failed, skipped, and unavailable per exact manifest SHA-256"),
    ("evidence_rust_cargo_project_lockfile_and_toolchain", "evidence_manifest", case_evidence_rust_cargo_project_lockfile_and_toolchain,
     "Rust cargo run binds Cargo.lock (fully_locked=true), cargo/rustc toolchain, and RerunEvidence without false drift"),
]


def _scrub_home(text: str) -> str:
    home = os.environ.get("HOME", "")
    if home:
        text = text.replace(home, "<home>")
    return text


def run_single_case(binary: Path, entry: tuple[str, str, callable, str]) -> dict:
    name, group, fn, expectation = entry
    t0 = time.monotonic()
    try:
        info = fn(binary)
        return {
            "case": name,
            "group": group,
            "status": "pass",
            "expectation": expectation,
            "detail": info,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
    except BaseException as exc:
        return {
            "case": name,
            "group": group,
            "status": "fail",
            "expectation": expectation,
            "error": _scrub_home(f"{type(exc).__name__}: {exc}"),
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }


def run_suite(binary: Path, workers: int, binary_label: str) -> dict:
    bin_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    if workers <= 1:
        results = [run_single_case(binary, c) for c in CASES]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda c: run_single_case(binary, c), CASES))

    by_group: dict[str, dict[str, int]] = {}
    for g in EXPECTED_GROUPS:
        g_res = [r for r in results if r["group"] == g]
        by_group[g] = {
            "total": len(g_res),
            "passed": sum(1 for r in g_res if r["status"] == "pass"),
            "failed": sum(1 for r in g_res if r["status"] == "fail"),
        }

    passed = sum(1 for r in results if r["status"] == "pass")
    failed = sum(1 for r in results if r["status"] == "fail")
    return {
        "binary_label": binary_label,
        "binary_sha256": bin_sha,
        "workers": workers,
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "unverified": 0,
        "ignored": 0,
        "groups": by_group,
        "cases": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Stop-evidence 30-case verification suite")
    parser.add_argument("--bin", type=Path, default=DEFAULT_RELEASE_BIN)
    parser.add_argument("--binary-label", type=str, default=None)
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--allow-failures", action="store_true")
    args = parser.parse_args()

    binary = args.bin.resolve()
    if not binary.is_file():
        raise SystemExit(f"Binary not found: {binary}")
    label = args.binary_label
    if label is None:
        try:
            label = binary.relative_to(REPO).as_posix()
        except ValueError:
            label = f"<disposable:{binary.name}>"

    report = run_suite(binary, max(1, args.workers), label)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    summary = {
        "binary_label": report["binary_label"],
        "binary_sha256": report["binary_sha256"][:12],
        "workers": report["workers"],
        "passed": report["passed"],
        "failed": report["failed"],
        "total": report["total"],
        "groups": report["groups"],
    }
    print(json.dumps(summary, indent=2))
    if report["failed"] > 0 and not args.allow_failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
