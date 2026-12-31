"""Run identical privacy-permission error-injection assertions across release,
disabled-guard controls, and restored candidate at workers=1 and 4.

Needs zero bwrap namespaces (exercises token create and hook install directly).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from oracle import assert_no_ancestor_git, check_owner_only, sha256_file  # noqa: E402


def build_shim(td: Path) -> Path:
    so = td / "inject_perm_fail.so"
    src = HERE / "inject_perm_fail.c"
    gcc = shutil.which("gcc") or "/usr/bin/gcc"
    subprocess.run([gcc, "-shared", "-fPIC", "-O2", "-o", str(so), str(src), "-ldl"], check=True)
    return so


def make_git(base: Path, name: str, env: dict[str, str]) -> Path:
    repo = base / name
    repo.mkdir(parents=True)
    genv = dict(env)
    genv.update(
        {
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        }
    )
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo), env=genv, check=True)
    (repo / "app.py").write_text("def f():\n    return 1\n")
    subprocess.run(["git", "add", "."], cwd=str(repo), env=genv, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=str(repo), env=genv, check=True)
    return repo


def run_one_binary(binary: Path, shim: Path, workers: int, tmp_dir: str) -> dict[str, Any]:
    td = Path(tempfile.mkdtemp(prefix="cc-a4-priv-", dir=tmp_dir)).resolve()
    assert_no_ancestor_git(td)
    try:
        home = td / "home"
        home.mkdir(mode=0o700)
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "TOKIO_WORKER_THREADS": str(workers),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        }

        def cli(args: list[str], extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
            e = dict(base_env)
            e.update(extra)
            return subprocess.run([str(binary), *args], cwd=str(td), env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False)

        # 1. Default token create permissions
        cfg_tok_norm = td / "cfg-tok-norm"
        p_tok_norm = cli(["token", "create", "norm"], {"CODE_COMPANION_CONFIG_DIR": str(cfg_tok_norm)})
        tok_norm_dir = check_owner_only(cfg_tok_norm, is_dir=True)
        tok_norm_file = check_owner_only(cfg_tok_norm / "tokens.json", is_dir=False)

        # 2. Default hook install permissions
        ws_norm = make_git(td, "ws-norm", base_env)
        cfg_hk_norm = td / "cfg-hk-norm"
        p_hk_norm = cli(["hook", "--root", str(ws_norm), "install", "--agent", "claude"], {"CODE_COMPANION_CONFIG_DIR": str(cfg_hk_norm)})
        hk_norm_dir = check_owner_only(cfg_hk_norm, is_dir=True)
        hk_norm_key = check_owner_only(cfg_hk_norm / "hook_signing.key", is_dir=False)

        # 3. Injected EPERM on exact pre-existing 0755 config dir (token create)
        cfg_tok_fail = td / "cfg-tok-fail"
        cfg_tok_fail.mkdir(mode=0o755)
        cfg_tok_fail.chmod(0o755)
        log_tok = td / "tok.log"
        p_tok_fail = cli(
            ["token", "create", "fail"],
            {
                "CODE_COMPANION_CONFIG_DIR": str(cfg_tok_fail),
                "LD_PRELOAD": str(shim),
                "CC_INJECT_FAIL_PREFIX": str(cfg_tok_fail),
                "CC_INJECT_EXACT": "1",
                "CC_INJECT_LOG": str(log_tok),
            },
        )
        tok_hits = log_tok.read_text().splitlines() if log_tok.exists() else []
        tok_fail_dir = check_owner_only(cfg_tok_fail, is_dir=True)

        # 4. Injected EPERM on pre-existing 0755 config dir (hook install)
        ws_hk_dir = make_git(td, "ws-hk-dir", base_env)
        cfg_hk_dir = td / "cfg-hk-dir"
        cfg_hk_dir.mkdir(mode=0o755)
        cfg_hk_dir.chmod(0o755)
        log_hk_dir = td / "hk-dir.log"
        p_hk_dir = cli(
            ["hook", "--root", str(ws_hk_dir), "install", "--agent", "claude"],
            {
                "CODE_COMPANION_CONFIG_DIR": str(cfg_hk_dir),
                "LD_PRELOAD": str(shim),
                "CC_INJECT_FAIL_PREFIX": str(cfg_hk_dir),
                "CC_INJECT_LOG": str(log_hk_dir),
            },
        )
        hk_dir_hits = log_hk_dir.read_text().splitlines() if log_hk_dir.exists() else []
        hk_dir_after = check_owner_only(cfg_hk_dir, is_dir=True)
        hk_dir_key_after = check_owner_only(cfg_hk_dir / "hook_signing.key", is_dir=False)

        # 5. Injected EPERM on signing key file inside an already-0700 config dir (hook install)
        ws_hk_key = make_git(td, "ws-hk-key", base_env)
        cfg_hk_key = td / "cfg-hk-key"
        cfg_hk_key.mkdir(mode=0o700)
        cfg_hk_key.chmod(0o700)
        log_hk_key = td / "hk-key.log"
        p_hk_key = cli(
            ["hook", "--root", str(ws_hk_key), "install", "--agent", "claude"],
            {
                "CODE_COMPANION_CONFIG_DIR": str(cfg_hk_key),
                "LD_PRELOAD": str(shim),
                "CC_INJECT_FAIL_PREFIX": str(cfg_hk_key) + "/",
                "CC_INJECT_LOG": str(log_hk_key),
            },
        )
        hk_key_hits = log_hk_key.read_text().splitlines() if log_hk_key.exists() else []
        hk_key_after = check_owner_only(cfg_hk_key / "hook_signing.key", is_dir=False)

        # Evaluate strict assertions identically for every binary
        checks = {
            "default_token_owner_only": p_tok_norm.returncode == 0 and tok_norm_dir["owner_only"] and tok_norm_file["owner_only"],
            "default_hook_owner_only": p_hk_norm.returncode == 0 and hk_norm_dir["owner_only"] and hk_norm_key["owner_only"],
            "token_refuses_dir_eperm": p_tok_fail.returncode != 0 and len(tok_hits) > 0 and not (cfg_tok_fail / "tokens.json").exists(),
            "hook_refuses_dir_eperm": p_hk_dir.returncode != 0 and len(hk_dir_hits) > 0 and not (cfg_hk_dir / "hook_signing.key").exists(),
            "hook_refuses_key_eperm": p_hk_key.returncode != 0 and len(hk_key_hits) > 0 and not (cfg_hk_key / "hook_signing.key").exists(),
        }
        return {
            "binary_sha256": sha256_file(binary),
            "workers": workers,
            "checks": checks,
            "all_passed": all(checks.values()),
            "details": {
                "default_token": {"rc": p_tok_norm.returncode, "dir": tok_norm_dir["mode"], "file": tok_norm_file["mode"]},
                "default_hook": {"rc": p_hk_norm.returncode, "dir": hk_norm_dir["mode"], "key": hk_norm_key["mode"]},
                "token_dir_eperm": {"rc": p_tok_fail.returncode, "hits": len(tok_hits), "dir_after": tok_fail_dir["mode"], "tokens_exists": (cfg_tok_fail / "tokens.json").exists()},
                "hook_dir_eperm": {"rc": p_hk_dir.returncode, "hits": len(hk_dir_hits), "dir_after": hk_dir_after["mode"], "key_after": hk_dir_key_after["mode"], "key_exists": (cfg_hk_dir / "hook_signing.key").exists()},
                "hook_key_eperm": {"rc": p_hk_key.returncode, "hits": len(hk_key_hits), "key_after": hk_key_after["mode"], "key_exists": (cfg_hk_key / "hook_signing.key").exists()},
            },
        }
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--release", required=True)
    ap.add_argument("--patched", required=True)
    ap.add_argument("--disabled-tokens", required=True)
    ap.add_argument("--disabled-hooks", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tmp-dir", default="/var/tmp")
    args = ap.parse_args()

    td = Path(tempfile.mkdtemp(prefix="cc-a4-shim-", dir=args.tmp_dir)).resolve()
    try:
        shim = build_shim(td)
        targets = [
            ("release", Path(args.release).resolve()),
            ("disabled_tokens", Path(args.disabled_tokens).resolve()),
            ("disabled_hooks", Path(args.disabled_hooks).resolve()),
            ("patched", Path(args.patched).resolve()),
        ]
        report: dict[str, Any] = {"runs": {}}
        for label, path in targets:
            report["runs"][label] = {}
            for w in (1, 4):
                res = run_one_binary(path, shim, w, args.tmp_dir)
                report["runs"][label][f"{w}w"] = res
                print(f"[{label:15s} w={w}] all_passed={res['all_passed']} checks={res['checks']}")

        # Verify expected control sensitivity
        ok = True
        for w in ("1w", "4w"):
            if report["runs"]["release"][w]["all_passed"]:
                ok = False
            if report["runs"]["disabled_tokens"][w]["checks"]["token_refuses_dir_eperm"]:
                ok = False
            if report["runs"]["disabled_hooks"][w]["checks"]["hook_refuses_dir_eperm"]:
                ok = False
            if report["runs"]["disabled_hooks"][w]["checks"]["hook_refuses_key_eperm"]:
                ok = False
            if not report["runs"]["patched"][w]["all_passed"]:
                ok = False
        report["control_sensitivity_verified"] = ok
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"control_sensitivity_verified={ok} out={out_path}")
        return 0 if ok else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
