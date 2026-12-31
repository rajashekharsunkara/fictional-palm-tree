"""Round 41 general-path and excluded-data privacy suite (20 checks).

Verifies:
- 4 allowed general & template paths (`src/core/engine.py`, `docs/api/index.md`,
  `.env.example`, `config/.env.sample`) retain sealed 0400 copies and extract cleanly.
- 8 checkpoint-excluded & nested-git paths (`dist/bundle.js`, `build/output.txt`,
  `node_modules/pkg/index.js`, `target/generated.rs`, `.venv/lib/site.py`,
  `__pycache__/cached.txt`, `src/compiled.pyc`, `vendor/subrepo/lib.py` under
  nested `vendor/subrepo/.git`) are refused before creating any slot in `retained/`.
- 4 protected secret paths (`.env`, `sub/.env.local`, `keys/id_ed25519`,
  `sub/credentials.json`) are refused with zero archive entries.
- 4 secret-content & post-displacement secret-injection checks on ordinary allowed paths:
  existing AWS key in `before`, existing PEM private key in `before`, proposed GitHub
  token in `after`, and post-displacement GitHub token written through a held `O_RDWR`
  handle (blocked at `discover.py inspect`/`extract` with zero secret substrings leaked).
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import StdioMcpClient, digest as file_digest

AWS_SECRET = "AKIA" + "IOSFODNN7EXAMPLE"
GH_SECRET = "ghp_" + "1234567890abcdefghijklmnopqrstuv"
PEM_SECRET = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END PRIVATE KEY-----\n"


def setup_base(binary, tmp):
    base = Path(tmp).resolve()
    base.chmod(0o700)
    project = base / "project"
    (project / "src").mkdir(parents=True)
    (project / "src/anchor.txt").write_text("anchor\n")
    cfg = base / "private"
    cfg.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
    env.update(HOME=str(base), CODE_COMPANION_CONFIG_DIR=str(cfg))
    proc = subprocess.run(
        [str(binary), "task", "start", "--root", str(project), "--file", "src/anchor.txt"],
        env=env,
        cwd=base,
        capture_output=True,
        text=True,
        check=True,
    )
    task_id = json.loads(proc.stdout)["task"]
    launch = base / "launch"
    launch.write_text(f'#!/bin/sh\nexec "{binary}" "$@" --observe-task "{task_id}"\n')
    launch.chmod(0o700)
    return base, project, env, launch


def inspect_cmd(base):
    return subprocess.run(
        [sys.executable, "-B", str(HERE / "discover.py"), "inspect", str(base)],
        capture_output=True,
        text=True,
        check=True,
    )


def extract_cmd(base, op_id):
    return subprocess.run(
        [sys.executable, "-B", str(HERE / "discover.py"), "extract", str(base), op_id],
        capture_output=True,
        text=True,
    )


def check_allowed_path(binary, rel, before, after):
    with tempfile.TemporaryDirectory(prefix="r41-allow-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        p = project / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(before)
        with StdioMcpClient(launch, project, env) as c:
            msg, err = c.call_tool("write_file", {"file_path": rel, "content": after})
            if err or p.read_text() != after:
                raise AssertionError(f"allowed path {rel} failed: {msg}")
        rep = json.loads(inspect_cmd(base).stdout)
        op = next((o for o in rep["operations"] if o["path"] == rel), None)
        if not op or not (op["sealed"] and op["extractable"] and not op["privacy_blocked"]):
            raise AssertionError(f"allowed path {rel} bad inspect record: {op}")
        ex = extract_cmd(base, op["operation"])
        if ex.returncode != 0:
            raise AssertionError(f"allowed path {rel} extract failed: {ex.stderr}")
        if (base / "exports" / f"{op['operation']}.txt").read_text() != before:
            raise AssertionError(f"allowed path {rel} extracted wrong bytes")
        if p.read_text() != after:
            raise AssertionError(f"extract altered live file {rel}")
        return {"group": "allowed_general", "path": rel, "sealed": True, "extracted": True}


def sample_for_ext(rel):
    if rel.endswith(".js"):
        return "const x = 1;\n", "const x = 2;\n"
    if rel.endswith(".rs"):
        return "fn f() -> i32 { 1 }\n", "fn f() -> i32 { 2 }\n"
    if rel.endswith(".py"):
        return "X = 1\n", "X = 2\n"
    return "excluded original content\n", "excluded updated content\n"


def check_excluded_path(binary, group, rel, nested_git=False):
    with tempfile.TemporaryDirectory(prefix="r41-excl-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        if nested_git:
            (project / "vendor/subrepo/.git").mkdir(parents=True)
            (project / "vendor/subrepo/.git/HEAD").write_text("ref: refs/heads/main\n")
        p = project / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        initial, updated = sample_for_ext(rel)
        p.write_text(initial)
        with StdioMcpClient(launch, project, env) as c:
            msg, err = c.call_tool("write_file", {"file_path": rel, "content": updated})
        retained = base / "retained"
        slots = list(retained.iterdir()) if retained.exists() else []
        if not err:
            raise AssertionError(f"excluded path {rel} was accepted instead of refused")
        if slots:
            raise AssertionError(f"excluded path {rel} leaked archive slot(s): {slots}")
        if p.read_text() != initial:
            raise AssertionError(f"excluded path {rel} bytes changed despite refusal")
        return {"group": group, "path": rel, "refused": True, "archive_entries": 0}


def check_secret_content(binary, kind):
    with tempfile.TemporaryDirectory(prefix="r41-sec-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        if kind == "before_aws":
            rel = "src/settings.py"
            secret = AWS_SECRET
            before = f'AWS_ID = "{secret}"\n'
            after = 'AWS_ID = "clean"\n'
        elif kind == "before_pem":
            rel = "src/settings.txt"
            secret = "BEGIN PRIVATE KEY"
            before = PEM_SECRET
            after = "clean text\n"
        elif kind == "after_github":
            rel = "src/settings.py"
            secret = GH_SECRET
            before = 'TOKEN = "none"\n'
            after = f'TOKEN = "{secret}"\n'
        else:
            raise ValueError(kind)

        p = project / rel
        p.write_text(before)
        with StdioMcpClient(launch, project, env) as c:
            msg, err = c.call_tool("write_file", {"file_path": rel, "content": after})
        retained = base / "retained"
        slots = list(retained.iterdir()) if retained.exists() else []
        if not err:
            raise AssertionError(f"secret content ({kind}) was accepted into private recovery")
        if slots:
            raise AssertionError(f"secret content ({kind}) leaked into retained/: {slots}")
        if p.read_text() != before:
            raise AssertionError(f"secret content ({kind}) modified live file")
        if secret in msg:
            raise AssertionError(f"secret content ({kind}) echoed raw secret in MCP error")
        return {"group": "secret_content", "kind": kind, "refused": True, "archive_entries": 0, "leaked": False}


def check_post_displacement_secret_injection(binary):
    with tempfile.TemporaryDirectory(prefix="r41-postsec-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        p = project / "src/clean.py"
        p.write_text('TOKEN = "placeholder"\n')
        with p.open("r+b", buffering=0) as w:
            with StdioMcpClient(launch, project, env) as c:
                msg, err = c.call_tool("write_file", {"file_path": "src/clean.py", "content": 'TOKEN = "next"\n'})
                if err:
                    raise AssertionError(f"clean displacement failed: {msg}")
            payload = f'TOKEN = "{GH_SECRET}"\n'.encode()
            w.seek(0)
            w.write(payload)
            w.truncate()
            os.fsync(w.fileno())

        iproc = inspect_cmd(base)
        if GH_SECRET in iproc.stdout or GH_SECRET in iproc.stderr:
            raise AssertionError("inspect leaked post-displacement secret")
        rep = json.loads(iproc.stdout)
        op = next(o for o in rep["operations"] if o["path"] == "src/clean.py")
        if not (op["privacy_blocked"] and not op["extractable"] and rep["frozen"]):
            raise AssertionError(f"post-displacement secret not blocked: {op}")
        ex = extract_cmd(base, op["operation"])
        if ex.returncode == 0:
            raise AssertionError("extract exported post-displacement secret-tainted file")
        if GH_SECRET in ex.stdout or GH_SECRET in ex.stderr:
            raise AssertionError("extract error leaked secret")
        exports = base / "exports"
        if exports.exists() and list(exports.iterdir()):
            raise AssertionError("secret-blocked extract left files in exports/")
        return {"group": "secret_content", "kind": "post_displacement_secret",
                "privacy_blocked": True, "extract_refused": True, "leaked": False}


def main():
    binary = Path(os.environ["STAGE1_BIN"]).resolve()
    cases = [
        lambda: check_allowed_path(binary, "src/core/engine.py", "X = 1\n", "X = 2\n"),
        lambda: check_allowed_path(binary, "docs/api/index.md", "# Title\n", "# Updated\n"),
        lambda: check_allowed_path(binary, ".env.example", "APP_PORT=8080\nAPI_KEY=changeme\n", "APP_PORT=9090\nAPI_KEY=changeme\n"),
        lambda: check_allowed_path(binary, "config/.env.sample", "MODE=dev\n", "MODE=prod\n"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", "dist/bundle.js"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", "build/output.txt"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", "node_modules/pkg/index.js"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", "target/generated.rs"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", ".venv/lib/site.py"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", "__pycache__/cached.txt"),
        lambda: check_excluded_path(binary, "checkpoint_excluded", "src/compiled.pyc"),
        lambda: check_excluded_path(binary, "nested_git", "vendor/subrepo/lib.py", nested_git=True),
        lambda: check_excluded_path(binary, "protected_secret_path", ".env"),
        lambda: check_excluded_path(binary, "protected_secret_path", "sub/.env.local"),
        lambda: check_excluded_path(binary, "protected_secret_path", "keys/id_ed25519"),
        lambda: check_excluded_path(binary, "protected_secret_path", "sub/credentials.json"),
        lambda: check_secret_content(binary, "before_aws"),
        lambda: check_secret_content(binary, "before_pem"),
        lambda: check_secret_content(binary, "after_github"),
        lambda: check_post_displacement_secret_injection(binary),
    ]
    passed, failed = [], []
    for idx, fn in enumerate(cases):
        try:
            passed.append(fn())
        except AssertionError as exc:
            failed.append({"index": idx, "assertion": str(exc)[:260]})
    print(json.dumps({
        "binary": file_digest(binary),
        "total": len(cases),
        "passed": passed,
        "failed": failed,
    }, indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed privacy checks")


if __name__ == "__main__":
    main()
