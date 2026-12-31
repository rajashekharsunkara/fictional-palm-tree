"""Exercise isolated preview (`trial create` + `trial serve`) on the exact 9 failing direct-edit inputs.

Direct editing cannot keep all 6 `after-handle` writes visible at the live path without
blocking idle open handles (`F_SETLEASE` rejected in Round 40). On the same 9 failing inputs
(6 `before` + 3 `after-handle` unlink routes), an isolated trial copy keeps all 9 original
independent saves `live_preserved` at the original path with 0 displaced and 0 lost bytes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

class Client:
    def __init__(self, argv: list[str], cwd: Path, env: dict):
        self._argv = argv
        self._cwd = str(cwd)
        self._env = env
        self._next_id = 1
        self._proc = None

    def __enter__(self):
        self._proc = subprocess.Popen(
            self._argv,
            cwd=self._cwd,
            env=self._env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._rpc("initialize", {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "writers-preview", "version": "1"},
        })
        self._proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self._proc.stdin.flush()
        return self

    def __exit__(self, *_):
        if self._proc:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()

    def _rpc(self, method: str, params: dict) -> dict:
        rid = self._next_id
        self._next_id += 1
        self._proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n")
        self._proc.stdin.flush()
        while True:
            line = self._proc.stdout.readline()
            if not line:
                err = self._proc.stderr.read()
                raise RuntimeError(f"MCP server closed unexpectedly during {method}: {err[-500:]}")
            msg = json.loads(line)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(f"MCP error: {msg['error']}")
                return msg["result"]

    def call_tool(self, name: str, arguments: dict) -> tuple[str, bool]:
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        text = "".join(block.get("text", "") for block in res.get("content", []))
        return text, bool(res.get("isError", False))

BEFORE = "owner baseline\n"
AFTER = "ai proposal\n"
OTHER = "independent owner change\n"
CASES = [
    ("write", "before"),
    ("replace", "before"),
    ("undo", "before"),
    ("restart", "before"),
    ("delete", "before"),
    ("remove", "before"),
    ("restart", "after-handle"),
    ("delete", "after-handle"),
    ("remove", "after-handle"),
]


def sha(data: str | None) -> str | None:
    return hashlib.sha256(data.encode()).hexdigest() if data is not None else None


def run_cli(binary: Path, env: dict, *args: str) -> dict:
    proc = subprocess.run(
        [str(binary), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(f"CLI failed {args} rc={proc.returncode}: {proc.stderr or proc.stdout}")
    return json.loads(proc.stdout)


def run_one(binary: Path, route: str, when: str, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-w1-prev-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        os.chmod(base, 0o700)
        home = base / "home"
        home.mkdir(mode=0o700)
        project = base / "project"
        (project / "dist").mkdir(parents=True)
        # Note: `trial create` accepts a selected non-sensitive output under dist/ or build/.
        basename = "new.txt" if route in ("delete", "remove") else "target.txt"
        rel = f"dist/{basename}"
        orig_file = project / rel
        orig_file.write_text(AFTER if route in ("delete", "remove") else BEFORE)
        sibling = project / "keep.txt"
        sibling.write_text("unrelated\n")

        env = dict(
            os.environ,
            HOME=str(home),
            CODE_COMPANION_CONFIG_DIR=str(home / ".config/code-companion"),
            TMPDIR=str(base),
            TRIAL_TEST_WORKERS=str(workers),
        )
        created = run_cli(binary, env, "trial", "create", "--root", str(project), "--output", rel)
        trial_id = created["capture"]["id"]
        trial_dir = Path(created["directory"])
        trial_file = trial_dir / "work" / created["file"]

        with orig_file.open("r+b", buffering=0) as writer:
            with Client([str(binary), "trial", "serve", trial_id], cwd=trial_dir / "work", env=env) as c:
                if route in ("undo", "delete"):
                    _, err = c.call_tool("write_file", {"file_path": created["file"], "content": AFTER})
                    if err:
                        raise AssertionError(f"trial setup write failed: {route}")

                if when == "before":
                    writer.seek(0)
                    writer.write(OTHER.encode())
                    writer.truncate()
                    os.fsync(writer.fileno())

                if route == "write":
                    _, err = c.call_tool("write_file", {"file_path": created["file"], "content": AFTER})
                elif route == "replace":
                    _, err = c.call_tool(
                        "replace_lines",
                        {"file_path": created["file"], "start_line": 1, "end_line": 1, "replacement_content": AFTER},
                    )
                elif route in ("undo", "delete"):
                    _, err = c.call_tool("undo_last_edit", {"file_path": created["file"]})
                else:
                    _, err = c.call_tool("write_file", {"file_path": created["file"], "content": AFTER})

                if when == "after-handle":
                    writer.seek(0)
                    writer.write(OTHER.encode())
                    writer.truncate()
                    os.fsync(writer.fileno())

                handle_linked = os.fstat(writer.fileno()).st_nlink > 0

            if route in ("restart", "remove"):
                with Client([str(binary), "trial", "serve", trial_id], cwd=trial_dir / "work", env=env) as c2:
                    _, err = c2.call_tool("undo_last_edit", {"file_path": created["file"]})

        orig_after = orig_file.read_text() if orig_file.exists() else None
        sibling_after = sibling.read_text() if sibling.exists() else None
        trial_after = trial_file.read_text() if trial_file.exists() else None
        live_preserved = orig_after == OTHER and handle_linked and sibling_after == "unrelated\n"
        return {
            "id": f"preview_{route}_{when}",
            "route": route,
            "timing": when,
            "classification": "live_preserved" if live_preserved else "destructive_loss",
            "original_live_preserved": live_preserved,
            "original_writer_linked": handle_linked,
            "original_after_sha256": sha(orig_after),
            "expected_other_sha256": sha(OTHER),
            "sibling_intact": sibling_after == "unrelated\n",
            "trial_mutated_independently": trial_after != orig_after,
            "trial_error": bool(err),
            "passed": live_preserved,
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--label", default="<binary>")
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    binary = Path(args.bin).resolve()
    bin_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    cases = [run_one(binary, route, when, args.workers) for route, when in CASES]
    passed = sum(c["passed"] for c in cases)
    report = {
        "suite": "isolated_preview_on_9_failing_inputs",
        "binary": args.label,
        "binary_sha256": bin_sha,
        "workers": args.workers,
        "total": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "cases": cases,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"total": len(cases), "passed": passed, "failed": len(cases) - passed}))
    if passed != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
