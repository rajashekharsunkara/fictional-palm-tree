"""Disposable builder for the Agent 3 attribution lab (Linux only).

Every variant is derived from one frozen, hashed copy of the working sources.
Nothing is written to the checkout except this directory's evidence.

    python3 -B lab.py snapshot
    python3 -B lab.py stage VARIANT
    python3 -B lab.py build VARIANT            # exit 3 = incomplete, run again
    python3 -B lab.py cargo VARIANT -- ARGS    # same budget rule

Scratch location: $AGENT3_SCRATCH, else the sandbox scratch mount if present,
else /var/tmp/agent3-attribution. The command channel used for this round had a
60 s limit at first and 600 s after the owner raised it, but the client
connector gives up sooner, so a command is stopped and reported as incomplete
after 170 s; --budget 0 disables the limit.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RUST = REPO / "code-companion-rs"
EVAL = REPO / "evaluation"
_MOUNT = Path("/home/rajashekharsunkara/Documents/code-companion-mcp-scratch")
SCRATCH = Path(
    os.environ.get("AGENT3_SCRATCH")
    or (_MOUNT / "agent3-attribution" if _MOUNT.is_dir() else "/var/tmp/agent3-attribution")
)
SNAP = SCRATCH / "snapshot"

# Layers are applied in order to a copy of the snapshot.
VARIANTS: dict[str, list[str]] = {
    "base": [],
    "perfile": ["perfile:patched"],
    "perfile-neg": ["perfile:negative_control"],
    "capture": ["capture"],
    "r51-first": ["capture", "apply:evaluation/unfinished_recovery/evidence/first.patch"],
    "r51": ["capture", "apply:evaluation/unfinished_recovery/recovery.patch"],
    "integ": [
        "capture",
        "apply:evaluation/unfinished_recovery/recovery.patch",
        "apply:evaluation/stage1_parallel/attribution/candidate.patch",
    ],
}


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inventory(root: Path) -> list[str]:
    rows = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rows.append(f"{digest}  {path.relative_to(root).as_posix()}")
    return rows


def snapshot() -> None:
    if SNAP.exists():
        raise SystemExit(f"snapshot already frozen at {SNAP}; remove it deliberately to refreeze")
    work = SNAP / "code-companion-rs"
    work.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "action.yml", "README.md"):
        shutil.copy2(RUST / name, work / name)
    for name in ("crates", "scripts", ".github"):
        if (RUST / name).is_dir():
            shutil.copytree(RUST / name, work / name, ignore=shutil.ignore_patterns("__pycache__"))
    if (REPO / "action.yml").is_file():
        shutil.copy2(REPO / "action.yml", SNAP / "action.yml")
    if (REPO / ".github").is_dir():
        shutil.copytree(REPO / ".github", SNAP / ".github")
    rows = inventory(SNAP)
    out = HERE / "evidence/inputs.sha256"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(rows) + "\n")
    print(f"snapshot: {len(rows)} files")


def variant_dir(name: str) -> Path:
    return SCRATCH / "v" / name / "code-companion-rs"


def touch(work: Path) -> None:
    """Copies share Cargo's identity for workspace crates and one target directory.

    Without fresh timestamps Cargo can keep another copy's object code, so every
    build and Cargo command touches this copy's sources first.
    """
    now = time.time()
    for source in work.glob("crates/**/*.rs"):
        os.utime(source, (now, now))


def stage(name: str) -> Path:
    layers = VARIANTS[name]
    root = SCRATCH / "v" / name
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(SNAP, root)
    work = root / "code-companion-rs"
    for layer in layers:
        if layer == "capture":
            build = load("capture_build", EVAL / "capture_gaps/build.py")
            build.apply_patches("candidate", work)
        elif layer.startswith("perfile:"):
            builder = load("undo_build", EVAL / "undo_binding/build_undo_candidate.py")
            builder.apply_patch(work / "crates", layer.split(":", 1)[1])
        elif layer.startswith("apply:"):
            patch = REPO / layer.split(":", 1)[1]
            subprocess.run(["git", "apply", "--whitespace=error", str(patch)], cwd=work, check=True)
        else:
            raise SystemExit(f"unknown layer {layer}")
    print(f"staged {name}: {layers} -> {work}")
    return work


def cargo_env(target: str) -> dict[str, str]:
    env = dict(os.environ)
    home = SCRATCH / "home"
    tmp = SCRATCH / "tmp"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    host_cargo = Path("/home/rajashekharsunkara/.cargo")
    if host_cargo.is_dir():
        env["CARGO_HOME"] = str(host_cargo)
    host_rustup = Path("/home/rajashekharsunkara/.rustup")
    if host_rustup.is_dir():
        env["RUSTUP_HOME"] = str(host_rustup)
    env.update(
        HOME=str(home),
        TMPDIR=str(tmp),
        CARGO_TARGET_DIR=str(SCRATCH / target),
        CC="/usr/bin/gcc",
        CXX="/usr/bin/g++",
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="/usr/bin/gcc",
        CARGO_BUILD_JOBS=os.environ.get("AGENT3_JOBS", "2"),
        CARGO_TERM_COLOR="never",
        PATH=f"/usr/bin:{env.get('PATH', '')}",
        # Shared 8 GB host: symbols and incremental state cost memory and change no
        # behaviour. Debug assertions and overflow checks stay on.
        CARGO_PROFILE_DEV_DEBUG="0",
        CARGO_PROFILE_TEST_DEBUG="0",
        CARGO_INCREMENTAL="0",
    )
    return env


def budgeted(args: list[str], cwd: Path, env: dict[str, str], budget: float, log: Path) -> int:
    """Run args; on budget expiry stop the whole process group and return 3."""
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("wb") as sink:
        proc = subprocess.Popen(
            ["nice", "-n", "10", *args],
            cwd=cwd,
            env=env,
            stdout=sink,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            code = proc.wait(timeout=budget or None)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGINT)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            code = 3
    lines = log.read_text(errors="replace").splitlines()
    print("\n".join(lines[-40:]))
    print(f"exit={code}" + ("  INCOMPLETE: budget expired, run again" if code == 3 else ""))
    return code


def build(name: str, target: str, budget: float) -> int:
    work = variant_dir(name)
    env = cargo_env(target)
    touch(work)
    code = budgeted(
        ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
        work,
        env,
        budget,
        SCRATCH / f"logs/build-{name}.log",
    )
    if code == 0:
        out = SCRATCH / "bin" / name
        out.parent.mkdir(exist_ok=True)
        shutil.copy2(SCRATCH / target / "debug/code-companion", out)
        print(hashlib.sha256(out.read_bytes()).hexdigest(), out)
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("snapshot", "stage", "build", "cargo", "where"))
    parser.add_argument("variant", nargs="?", choices=sorted(VARIANTS))
    parser.add_argument("--target", default="target")
    parser.add_argument("--budget", type=float, default=170.0)
    parser.add_argument("rest", nargs="*")
    args = parser.parse_args()
    if args.command == "snapshot":
        snapshot()
    elif args.command == "where":
        print(SCRATCH)
    elif args.command == "stage":
        stage(args.variant)
    elif args.command == "build":
        return build(args.variant, args.target, args.budget)
    else:
        touch(variant_dir(args.variant))
        return budgeted(
            ["cargo", *args.rest],
            variant_dir(args.variant),
            cargo_env(args.target),
            args.budget,
            SCRATCH / f"logs/cargo-{args.variant}-{args.rest[0]}.log",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
