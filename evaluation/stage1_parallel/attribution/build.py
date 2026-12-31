"""Deterministic builder for Agent 3 attribution lab (Linux only).

Exact prerequisite application order from the frozen Round 42/51 working checkout:
  1. `evaluation/capture_gaps/build.py` -> `apply_patches("candidate", work)`
  2. `git apply --whitespace=error evaluation/unfinished_recovery/recovery.patch`
  3. `git apply --whitespace=error evaluation/stage1_parallel/attribution/candidate.patch`

Commands:
  python3 -B build.py stage VARIANT DEST_DIR     # stage source copy only
  python3 -B build.py build VARIANT OUT_BIN      # compile cc-cli into OUT_BIN
  python3 -B build.py check DEST_DIR LOG_FILE    # second-copy apply + clippy + cargo test --workspace
  python3 -B build.py export-patch               # regenerate candidate.patch from r51 vs integ
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RUST = REPO / "code-companion-rs"
EVAL = REPO / "evaluation"
PATCH_R51 = EVAL / "unfinished_recovery/recovery.patch"
PATCH_R51_FIRST = EVAL / "unfinished_recovery/evidence/first.patch"
PATCH_CAND = HERE / "candidate.patch"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def copy_base(dest_repo: Path) -> Path:
    work = dest_repo / "code-companion-rs"
    work.mkdir(parents=True, exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock", "action.yml", "README.md"):
        src = RUST / name
        if src.is_file():
            shutil.copy2(src, work / name)
    for name in ("crates", "scripts", ".github"):
        src = RUST / name
        if src.is_dir():
            shutil.copytree(src, work / name, ignore=shutil.ignore_patterns("__pycache__"))
    if (REPO / "action.yml").is_file():
        shutil.copy2(REPO / "action.yml", dest_repo / "action.yml")
    if (REPO / ".github").is_dir():
        shutil.copytree(REPO / ".github", dest_repo / ".github")
    return work


def apply_layers(variant: str, work: Path) -> list[str]:
    layers: list[str] = []
    if variant == "base":
        return layers
    if variant in ("perfile", "perfile-neg"):
        builder = load_module("undo_build", EVAL / "undo_binding/build_undo_candidate.py")
        mode = "patched" if variant == "perfile" else "negative_control"
        builder.apply_patch(work / "crates", mode)
        layers.append(f"undo_binding:{mode}")
        return layers
    # Prerequisite 1: capture_gaps candidate
    cap_build = load_module("capture_build", EVAL / "capture_gaps/build.py")
    cap_build.apply_patches("candidate", work)
    layers.append("capture_gaps:candidate")
    if variant == "capture":
        return layers
    # Prerequisite 2: Round 51 recovery patch (or first.patch)
    r51_patch = PATCH_R51_FIRST if variant == "r51-first" else PATCH_R51
    subprocess.run(["git", "apply", "--check", "--whitespace=error", str(r51_patch)], cwd=work, check=True)
    subprocess.run(["git", "apply", "--whitespace=error", str(r51_patch)], cwd=work, check=True)
    layers.append(str(r51_patch.relative_to(REPO)))
    if variant in ("r51-first", "r51"):
        return layers
    # Step 3: Agent 3 incremental candidate.patch
    subprocess.run(["git", "apply", "--check", "--whitespace=error", str(PATCH_CAND)], cwd=work, check=True)
    subprocess.run(["git", "apply", "--whitespace=error", str(PATCH_CAND)], cwd=work, check=True)
    layers.append(str(PATCH_CAND.relative_to(REPO)))
    if variant == "integ":
        return layers
    raise SystemExit(f"unknown variant: {variant}")


def cargo_env(target_dir: Path, tmp_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("CARGO_HOME", str(Path("/home/rajashekharsunkara/.cargo")))
    env.setdefault("RUSTUP_HOME", str(Path("/home/rajashekharsunkara/.rustup")))
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["TMPDIR"] = str(tmp_dir)
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/gcc"
    env["CARGO_BUILD_JOBS"] = os.environ.get("CARGO_BUILD_JOBS", "2")
    env["CARGO_TERM_COLOR"] = "never"
    env["PATH"] = f"/usr/bin:{env.get('PATH', '')}"
    return env


def seed_target_cache(target_dir: Path) -> None:
    src_debug = RUST / "target/debug"
    dst_debug = target_dir / "debug"
    if src_debug.is_dir() and not (dst_debug / "deps").exists():
        dst_debug.mkdir(parents=True, exist_ok=True)
        for sub in ("deps", "build", ".fingerprint"):
            if (src_debug / sub).is_dir():
                subprocess.run(
                    ["cp", "-a", "--reflink=auto", str(src_debug / sub), str(dst_debug / sub)],
                    check=True,
                )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("stage")
    s.add_argument("variant", choices=("base", "perfile", "perfile-neg", "capture", "r51-first", "r51", "integ"))
    s.add_argument("dest", type=Path)

    b = sub.add_parser("build")
    b.add_argument("variant", choices=("base", "perfile", "perfile-neg", "capture", "r51-first", "r51", "integ"))
    b.add_argument("out", type=Path)
    b.add_argument("--work-dir", type=Path, required=True)
    b.add_argument("--target-dir", type=Path, required=True)

    c = sub.add_parser("check")
    c.add_argument("work_dir", type=Path)
    c.add_argument("target_dir", type=Path)
    c.add_argument("log_file", type=Path)

    args = parser.parse_args()
    if args.cmd == "stage":
        if args.dest.exists():
            shutil.rmtree(args.dest)
        work = copy_base(args.dest)
        layers = apply_layers(args.variant, work)
        print(f"staged {args.variant}: {layers} -> {work}")
        return 0

    if args.cmd == "build":
        if args.work_dir.exists():
            shutil.rmtree(args.work_dir)
        work = copy_base(args.work_dir)
        layers = apply_layers(args.variant, work)
        args.target_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = args.target_dir / "tmp"
        tmp_dir.mkdir(exist_ok=True)
        for rs in (work / "crates").rglob("*.rs"):
            os.utime(rs, None)
        env = cargo_env(args.target_dir, tmp_dir)
        subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(args.target_dir / "debug/code-companion", args.out)
        print(f"built {args.variant} ({layers}): {sha256_file(args.out)} {args.out}")
        return 0

    if args.cmd == "check":
        if args.work_dir.exists():
            shutil.rmtree(args.work_dir)
        work = copy_base(args.work_dir)
        layers = apply_layers("integ", work)
        args.target_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = args.target_dir / "tmp"
        tmp_dir.mkdir(exist_ok=True)
        for rs in (work / "crates").rglob("*.rs"):
            os.utime(rs, None)
        env = cargo_env(args.target_dir, tmp_dir)
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        with args.log_file.open("w", encoding="utf-8") as log:
            log.write(f"layers: {layers}\n")
            log.write(f"candidate.patch sha256: {sha256_file(PATCH_CAND)}\n")
            log.write(f"recovery.patch sha256: {sha256_file(PATCH_R51)}\n\n")
            log.flush()
            clippy_cmd = [
                "cargo", "clippy", "--workspace", "--all-targets", "--offline", "--locked", "--", "-D", "warnings"
            ]
            log.write(f"$ {' '.join(clippy_cmd)}\n")
            log.flush()
            rc_clippy = subprocess.run(clippy_cmd, cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
            log.write(f"clippy exit={rc_clippy}\n\n")
            test_cmd = [
                "cargo", "test", "--workspace", "--offline", "--locked", "--no-fail-fast"
            ]
            log.write(f"$ {' '.join(test_cmd)}\n")
            log.flush()
            rc_test = subprocess.run(test_cmd, cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
            log.write(f"test exit={rc_test}\n")
        print(f"clippy exit={rc_clippy} test exit={rc_test} log={args.log_file}")
        return rc_clippy or rc_test

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
