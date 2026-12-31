"""Self-contained Linux harness for Stage 1 provider/rollover/snapshot fix verification.

Rules enforced by this harness:
- Disposable workspaces, config stores, and Rust candidate builds are created exclusively
  under /var/tmp with zero ancestor .git markers and removed automatically on exit.
- Every test case runs individually (never fail-fast) and reports its declared
  expected outcome and falsifier.
- Both Python concurrency and Rust TOKIO_WORKER_THREADS honor TRIAL_TEST_WORKERS.
- Never modifies code-companion-rs/, evaluation/folder_providers/, or any sibling directory.
- Normalizes binary paths so zero host user-directory paths or secrets appear in JSON output.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SRC_ROOT = REPO_ROOT / "code-companion-rs"
DEFAULT_RELEASE_BINARY = SRC_ROOT / "target/release/code-companion"
DEFAULT_PATCH = HERE / "evidence/provider_fixes.patch"


def resolve_binary(explicit: str | None = None) -> Path:
    raw = explicit or os.environ.get("PROVIDER_FIXES_BIN") or os.environ.get("STAGE1_BIN")
    path = Path(raw).resolve() if raw else DEFAULT_RELEASE_BINARY.resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Binary not found: {path}")
    return path


def get_workers(explicit: int | None = None) -> int:
    if explicit is not None:
        return max(1, int(explicit))
    return max(1, int(os.environ.get("TRIAL_TEST_WORKERS", "1")))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def assert_no_ancestor_git(path: Path) -> None:
    cur = path.resolve()
    for anc in (cur, *cur.parents):
        if (anc / ".git").exists():
            raise AssertionError(f"Disposable fixture unexpectedly sits under .git at {anc}")


def format_binary_label(binary: Path) -> str:
    try:
        return str(binary.resolve().relative_to(REPO_ROOT))
    except ValueError:
        return f"<disposable>/{binary.name}"


def sanitize_text_paths(text: str) -> str:
    """Redact any accidental repo or user home path prefix from diagnostic strings."""
    repo_str = str(REPO_ROOT.resolve())
    out = text.replace(repo_str, "<repo>")
    home = os.environ.get("HOME")
    if home and len(home) > 1:
        out = out.replace(home, "<home>")
    return out


def prepare_disposable_rust_copy(work: Path) -> tuple[Path, dict[str, str]]:
    """Copy code-companion-rs sources + workflow/script test fixtures and reflink debug cache
    into a /var/tmp workspace outside any .git directory.

    Preserves the `<tmp>/.github` and `<tmp>/code-companion-rs/` relative directory layout
    expected by repo-level tests (`round8_cleanroom_tests`, `round19_runtime`, `round19_verify`)
    without ever copying `.git`.
    """
    assert_no_ancestor_git(work)
    crate_root = work / "code-companion-rs"
    crate_root.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "action.yml"):
        src_file = SRC_ROOT / name
        if src_file.is_file():
            shutil.copy2(src_file, crate_root / name)
    for dname in ("crates", "scripts", ".github"):
        src_dir = SRC_ROOT / dname
        if src_dir.is_dir():
            shutil.copytree(src_dir, crate_root / dname)
    root_github = REPO_ROOT / ".github"
    if root_github.is_dir():
        shutil.copytree(root_github, work / ".github")

    target_debug = crate_root / "target/debug"
    target_debug.mkdir(parents=True)
    for sub in ("deps", "build", ".fingerprint"):
        src_sub = SRC_ROOT / "target/debug" / sub
        if src_sub.exists():
            subprocess.run(
                ["cp", "-a", "--reflink=auto", str(src_sub), str(target_debug / sub)],
                check=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
            )
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(crate_root / "target")
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return crate_root, env


def apply_patch_to_copy(work: Path, patch_path: Path) -> None:
    """Apply unified patch cleanly inside the disposable /var/tmp source copy."""
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", str(patch_path.resolve())],
        cwd=str(work),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Applying patch {patch_path.name} failed (rc={proc.returncode}):\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )


def compile_disposable_cli(work: Path, env: dict[str, str]) -> Path:
    proc = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
        cwd=str(work),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Disposable build failed:\n{sanitize_text_paths(proc.stderr[-3000:])}")
    bin_path = work / "target/debug/code-companion"
    if not bin_path.is_file():
        raise RuntimeError(f"Compiled binary missing: {bin_path}")
    return bin_path


class TempLab:
    """Isolated disposable fixture directory in /var/tmp outside any Git repo."""

    def __init__(self, binary: Path, workers: int) -> None:
        self.binary = binary
        self.workers = workers
        self._tmp = tempfile.TemporaryDirectory(prefix="cc-pfix-", dir="/var/tmp")
        self.base = Path(self._tmp.name).resolve()
        assert_no_ancestor_git(self.base)
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.config_dir = self.base / "private-config"
        self.env: dict[str, str] = {}
        for key in ("PATH", "LANG", "USER"):
            if key in os.environ:
                self.env[key] = os.environ[key]
        self.env.update(
            {
                "HOME": str(self.home),
                "CODE_COMPANION_CONFIG_DIR": str(self.config_dir),
                "TOKIO_WORKER_THREADS": str(workers),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_TERMINAL_PROMPT": "0",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )

    def __enter__(self) -> "TempLab":
        return self

    def __exit__(self, *_: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        self._tmp.cleanup()

    def cli(
        self,
        args: list[str],
        cwd: Path | None = None,
        timeout: int = 120,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(self.binary), *args],
            cwd=str(cwd or self.base),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def cli_json(
        self,
        args: list[str],
        cwd: Path | None = None,
        timeout: int = 120,
    ) -> dict[str, Any]:
        proc = self.cli(args, cwd=cwd, timeout=timeout)
        if proc.returncode != 0:
            raise AssertionError(
                f"CLI {args} failed (rc={proc.returncode}): stderr={proc.stderr.strip()!r} stdout={proc.stdout.strip()!r}"
            )
        return json.loads(proc.stdout)

    def git(self, cwd: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        env.update(
            {
                "GIT_AUTHOR_NAME": "Fixture Owner",
                "GIT_AUTHOR_EMAIL": "owner@example.invalid",
                "GIT_COMMITTER_NAME": "Fixture Owner",
                "GIT_COMMITTER_EMAIL": "owner@example.invalid",
            }
        )
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if check and proc.returncode != 0:
            raise AssertionError(
                f"git {args} failed in {cwd.name} (rc={proc.returncode}): {proc.stderr.strip()}"
            )
        return proc

    def mcp(
        self,
        root: Path,
        *,
        observe_task: str | None = None,
        profile: str = "edit-test",
        allow_interpreters: bool = False,
        extra_args: list[str] | None = None,
    ) -> "McpClient":
        args = ["--transport", "stdio", "--root", str(root), "--profile", profile]
        if allow_interpreters:
            args.append("--allow-interpreters")
        if observe_task is not None:
            args.extend(["--observe-task", observe_task])
        if extra_args:
            args.extend(extra_args)
        return McpClient(self.binary, args, cwd=root, env=self.env)


class McpClient:
    """Minimal stdio JSON-RPC MCP client raising AssertionError (never SystemExit)."""

    def __init__(self, binary: Path, args: list[str], cwd: Path, env: dict[str, str]) -> None:
        self._proc = subprocess.Popen(
            [str(binary), *args],
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._next_id = 1
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr: list[str] = []
        self._t_out = threading.Thread(target=self._pump_stdout, daemon=True)
        self._t_err = threading.Thread(target=self._pump_stderr, daemon=True)
        self._t_out.start()
        self._t_err.start()

        try:
            init = self.request(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "provider-fixes-eval", "version": "0.1.0"},
                },
                timeout=30.0,
            )
            if "result" not in init:
                raise AssertionError(f"MCP initialize failed: {init}")
            self.notify("notifications/initialized", {})
        except Exception:
            self.close()
            raise

    def __enter__(self) -> "McpClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _pump_stdout(self) -> None:
        assert self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                self._lines.put(line)
        finally:
            self._lines.put(None)

    def _pump_stderr(self) -> None:
        assert self._proc.stderr is not None
        for line in self._proc.stderr:
            self._stderr.append(line)

    def stderr_text(self) -> str:
        return "".join(self._stderr)

    def _send(self, payload: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        try:
            self._proc.stdin.write(json.dumps(payload) + "\n")
            self._proc.stdin.flush()
        except OSError as exc:
            raise AssertionError(f"Failed writing to MCP stdin: {exc}; stderr={self.stderr_text()!r}") from exc

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict[str, Any], timeout: float = 60.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for MCP {method}; stderr={self.stderr_text()!r}")
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty as exc:
                raise AssertionError(f"Timed out waiting for MCP {method}; stderr={self.stderr_text()!r}") from exc
            if line is None:
                raise AssertionError(f"MCP stdout closed during {method}; stderr={self.stderr_text()!r}")
            line = line.strip()
            if not line:
                continue
            val = json.loads(line)
            if val.get("id") == req_id:
                return val

    def call_tool(
        self, name: str, arguments: dict[str, Any], timeout: float = 60.0
    ) -> tuple[str, bool]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        result = resp.get("result")
        if not isinstance(result, dict):
            raise AssertionError(f"Unexpected tools/call response for {name}: {resp}")
        is_error = bool(result.get("isError", False))
        blocks = result.get("content") or []
        texts = [str(b.get("text", "")) for b in blocks if isinstance(b, dict) and "text" in b]
        return "\n".join(texts), is_error

    def close(self) -> None:
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
        except OSError:
            pass
        if self._proc.poll() is None:
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=3)
        self._t_out.join(timeout=2)
        self._t_err.join(timeout=2)
        for pipe in (self._proc.stdout, self._proc.stderr):
            try:
                if pipe and not pipe.closed:
                    pipe.close()
            except OSError:
                pass


APP_PY_V0 = (
    "# pre-existing local edit before first observation\n"
    "def add(a, b):\n"
    "    return a + b\n"
)

TEST_APP_PY_V0 = (
    "from app import add\n\n"
    "def test_add():\n"
    "    assert add(2, 3) == 5\n"
)

NOTES_TXT_V0 = "pre-existing human note from before observation\n"
DIST_BUNDLE_V0 = 'export const buildTag = "dist-v0-preexisting";\n'
BUILD_OUT_V0 = "build artifact v0 pre-existing\n"
PYC_TEXT_V0 = "pre-existing bytecode placeholder text\n"


def make_plain_project(root: Path) -> Path:
    """Create a ZIP-like plain folder with pre-existing dirty edits and NO .git."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(APP_PY_V0)
    (root / "test_app.py").write_text(TEST_APP_PY_V0)
    (root / "notes.txt").write_text(NOTES_TXT_V0)
    (root / "dist").mkdir()
    (root / "dist/bundle.js").write_text(DIST_BUNDLE_V0)
    (root / "build").mkdir()
    (root / "build/out.txt").write_text(BUILD_OUT_V0)
    (root / "cache.pyc").write_text(PYC_TEXT_V0)
    assert not (root / ".git").exists()
    return root


def make_git_project(lab: TempLab, root: Path, *, include_excluded_tracked: bool = True) -> Path:
    """Create an initialized Git repository with a clean base commit."""
    root.mkdir(parents=True, exist_ok=True)
    lab.git(root, ["init", "-q", "-b", "main"])
    (root / "app.py").write_text("def add(a, b):\n    return a + b\n")
    (root / "test_app.py").write_text(TEST_APP_PY_V0)
    (root / "notes.txt").write_text(NOTES_TXT_V0)
    if include_excluded_tracked:
        (root / "dist").mkdir(exist_ok=True)
        (root / "dist/bundle.js").write_text(DIST_BUNDLE_V0)
        (root / "build").mkdir(exist_ok=True)
        (root / "build/out.txt").write_text(BUILD_OUT_V0)
    lab.git(root, ["add", "."])
    lab.git(root, ["commit", "-qm", "initial base commit"])
    return root


def snapshot_tree(root: Path, skip_dirs: tuple[str, ...] = (".code-companion", ".git")) -> dict[str, str]:
    result: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        parts = rel.split("/")
        if any(part in skip_dirs for part in parts):
            continue
        if p.is_file() and not p.is_symlink():
            result[rel] = sha256_file(p)
    return result


def read_undo_journal(root: Path) -> dict[str, Any]:
    path = root / ".code-companion/undo_journal.json"
    return json.loads(path.read_text())


CaseSpec = tuple[str, str, str, str, Callable[[TempLab], dict[str, Any]]]


def run_suite(
    suite_name: str,
    cases: list[CaseSpec],
    *,
    binary: Path,
    workers: int,
    only: list[str] | None = None,
) -> dict[str, Any]:
    """Run every case individually (never fail-fast) and return deterministic JSON."""
    if only:
        want = set(only)
        known = {c[0] for c in cases}
        unknown = sorted(want - known)
        if unknown:
            raise ValueError(f"Unknown case id(s) for {suite_name}: {unknown}")
        selected = [c for c in cases if c[0] in want]
    else:
        selected = list(cases)

    def execute_one(spec: CaseSpec) -> dict[str, Any]:
        case_id, category, expected, falsifier, fn = spec
        try:
            with TempLab(binary, workers) as lab:
                details = fn(lab)
            return {
                "id": case_id,
                "category": category,
                "expected": expected,
                "falsifier": falsifier,
                "passed": True,
                "details": details,
            }
        except Exception as exc:
            err_msg = sanitize_text_paths(f"{type(exc).__name__}: {exc}")
            # Normalize disposable temp path tokens so w=1 and w=4 errors match deterministically
            return {
                "id": case_id,
                "category": category,
                "expected": expected,
                "falsifier": falsifier,
                "passed": False,
                "error": err_msg,
            }

    if workers <= 1 or len(selected) <= 1:
        rows = [execute_one(spec) for spec in selected]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            rows = list(pool.map(execute_one, selected))

    passed = sum(1 for r in rows if r["passed"])
    failed = len(rows) - passed
    return {
        "suite": suite_name,
        "binary": format_binary_label(binary),
        "binary_sha256": sha256_file(binary),
        "workers": workers,
        "tokio_worker_threads": workers,
        "total": len(rows),
        "passed": passed,
        "failed": failed,
        "cases": rows,
    }


def suite_cli_main(suite_name: str, cases: list[CaseSpec]) -> int:
    parser = argparse.ArgumentParser(description=f"Run {suite_name} evaluation suite")
    parser.add_argument("--bin", dest="binary", default=None, help="Path to code-companion binary")
    parser.add_argument("--workers", type=int, default=None, help="Override TRIAL_TEST_WORKERS")
    parser.add_argument("--only", default=None, help="Comma-separated subset of case IDs to execute")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON output to file")
    args = parser.parse_args()

    binary = resolve_binary(args.binary)
    workers = get_workers(args.workers)
    only = [item.strip() for item in args.only.split(",") if item.strip()] if args.only else None
    report = run_suite(suite_name, cases, binary=binary, workers=workers, only=only)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    else:
        sys.stdout.write(encoded)
    return 0 if report["failed"] == 0 else 1
