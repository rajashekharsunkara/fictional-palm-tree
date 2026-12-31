"""Deterministic builder for Agent 3 Round 54 follow-up (Linux, disposable copies only).

Exact application order on top of the frozen local checkout (HEAD e6fb6db + Rounds 20-54):
  1. evaluation/capture_gaps/build.py -> apply_patches("candidate", work)
  2. git apply --whitespace=error evaluation/unfinished_recovery/recovery.patch
  3. git apply --whitespace=error evaluation/stage1_parallel/attribution/candidate.patch
  4. git apply --whitespace=error evaluation/stage1_parallel/attribution/followup_54/followup.patch

Never modifies checkout sources, prior labs, or sibling agent folders.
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
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ATTR_DIR = HERE.parent
REPO = HERE.parents[3]
RUST = REPO / "code-companion-rs"
EVAL = REPO / "evaluation"

PATCH_R51 = EVAL / "unfinished_recovery/recovery.patch"
PATCH_ATTR = ATTR_DIR / "candidate.patch"
PATCH_FOLLOWUP = HERE / "followup.patch"

PAUSE = r'''
    if let Some(base) = std::env::var_os("TRIAL_PROBE") {
        let dir = std::path::Path::new(&base);
        if dir.join("armed").exists() {
            std::fs::write(dir.join("entered"), "SITE").unwrap();
            let start = std::time::Instant::now();
            while !dir.join("resume").exists() {
                assert!(start.elapsed().as_secs() < 15, "probe was not released");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
'''


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise ValueError(f"{path.name} [{label}]: expected 1 occurrence, found {count}")
    path.write_text(text.replace(old, new, 1))


def inject_probes(work: Path) -> None:
    """Inject the exact Round 35/52 TRIAL_PROBE pauses into a disposable copy only."""
    editor = work / "crates/cc-tools/src/editor.rs"
    storage = work / "crates/cc-storage/src/checkpoint.rs"
    for point, site in (
        ("write", "if let Err(e) = fs::write(target_path, content) {"),
        ("replace", "if let Err(e) = fs::write(target_path, new_text) {"),
        ("undo", "if let Err(err) = fs::write(&entry.path, &previous_content) {"),
        ("delete", "if let Err(err) = fs::remove_file(&entry.path) {"),
    ):
        replace_once(editor, site, PAUSE.replace("SITE", point) + site, f"probe:{point}")
    replace_once(
        storage,
        "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
        PAUSE.replace("SITE", "restart")
        + "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
        "probe:restart",
    )
    replace_once(
        storage,
        "            fs::remove_file(&full_path)?;\n            removed = true;",
        PAUSE.replace("SITE", "remove")
        + "            fs::remove_file(&full_path)?;\n            removed = true;",
        "probe:remove",
    )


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


def apply_git_patch(work: Path, patch: Path) -> None:
    subprocess.run(["git", "apply", "--check", "--whitespace=error", str(patch)], cwd=work, check=True)
    subprocess.run(["git", "apply", "--whitespace=error", str(patch)], cwd=work, check=True)


def apply_control(control: str, work: Path) -> None:
    ops_rs = work / "crates/cc-storage/src/operations.rs"
    server_rs = work / "crates/cc-cli/src/server.rs"

    if control == "ctrl-no-liveness-distinction":
        replace_once(
            ops_rs,
            """                        SessionLiveness::Live => in_progress = true,
                        SessionLiveness::Dead => interrupted = true,
                        SessionLiveness::Unknown => unknown = true,""",
            """                        SessionLiveness::Live => interrupted = true,
                        SessionLiveness::Dead => interrupted = true,
                        SessionLiveness::Unknown => interrupted = true,""",
            control,
        )
    elif control == "ctrl-no-unknown-liveness-guard":
        replace_once(
            ops_rs,
            """        Err(_) => return SessionLiveness::Unknown,""",
            """        Err(e) if e.kind() == io::ErrorKind::NotFound => return SessionLiveness::Dead,
        Err(_) => return SessionLiveness::Dead,""",
            f"{control}:open",
        )
        replace_once(
            ops_rs,
            """    if !meta.is_file() || meta.nlink() != 1 {
        return SessionLiveness::Unknown;
    }""",
            """    if !meta.is_file() {
        return SessionLiveness::Dead;
    }""",
            f"{control}:meta",
        )
    elif control == "ctrl-no-nlink-lock-check":
        replace_once(
            ops_rs,
            """    if !meta.is_file() || meta.nlink() != 1 {""",
            """    if !meta.is_file() {""",
            control,
        )
    elif control == "ctrl-no-scope-classify":
        replace_once(
            ops_rs,
            """                let reason = self.classify_undo_blockers(&blockers, session_id);""",
            """                let all_blockers = self.blocking_records_for_undo(&disk.records, session_id, None, None, &[]);
                let _ = &blockers;
                let reason = self.classify_undo_blockers(&all_blockers, session_id);""",
            f"{control}:begin",
        )
        replace_once(
            ops_rs,
            """            let reason = self.classify_undo_blockers(&blockers, session_id);""",
            """            let all_blockers = self.blocking_records_for_undo(&records, session_id, exclude_op_id, None, &[]);
            let _ = &blockers;
            let reason = self.classify_undo_blockers(&all_blockers, session_id);""",
            f"{control}:scope",
        )
    elif control == "ctrl-no-originating-liveness":
        replace_once(
            server_rs,
            """                if !state_ok {
                    let msg = if op.state == OperationState::InProgress {
                        if op.session_id == self.session_id {
                            "Refusing undo: originating operation is still in progress."
                        } else {
                            match handle.operations.probe_session_liveness(&op.session_id) {
                                cc_storage::SessionLiveness::Live => {
                                    "Refusing undo: originating operation is still in progress."
                                }
                                cc_storage::SessionLiveness::Unknown => {
                                    "Refusing undo: originating operation liveness is unknown."
                                }
                                cc_storage::SessionLiveness::Dead => {
                                    "Refusing undo: originating operation is incomplete or did not complete cleanly."
                                }
                            }
                        }
                    } else {
                        "Refusing undo: originating operation did not complete cleanly."
                    };
                    return Err(msg.to_string());
                }""",
            """                if !state_ok {
                    return Err(
                        "Refusing undo: originating operation is incomplete or did not complete cleanly."
                            .to_string(),
                    );
                }""",
            control,
        )
    elif control == "ctrl-no-perfile":
        orig_ctrls = load_module("orig_controls", ATTR_DIR / "controls.py")
        orig_ctrls.apply_control("ctrl-no-perfile", work)
    else:
        raise SystemExit(f"unknown control: {control}")


def apply_variant(variant: str, work: Path, probe: bool = False) -> list[str]:
    layers: list[str] = []
    if variant == "base":
        pass
    elif variant in ("perfile", "perfile-neg"):
        builder = load_module("undo_build", EVAL / "undo_binding/build_undo_candidate.py")
        mode = "patched" if variant == "perfile" else "negative_control"
        builder.apply_patch(work / "crates", mode)
        layers.append(f"undo_binding:{mode}")
    else:
        cap_build = load_module("capture_build", EVAL / "capture_gaps/build.py")
        cap_build.apply_patches("candidate", work)
        layers.append("capture_gaps:candidate")
        if variant != "capture":
            apply_git_patch(work, PATCH_R51)
            layers.append(str(PATCH_R51.relative_to(REPO)))
            if variant != "r51":
                apply_git_patch(work, PATCH_ATTR)
                layers.append(str(PATCH_ATTR.relative_to(REPO)))
                if variant != "integ":
                    apply_git_patch(work, PATCH_FOLLOWUP)
                    layers.append(str(PATCH_FOLLOWUP.relative_to(REPO)))
                    if variant != "candidate":
                        apply_control(variant, work)
                        layers.append(f"control:{variant}")
    if probe:
        inject_probes(work)
        layers.append("TRIAL_PROBE")
    return layers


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
    env["CARGO_PROFILE_DEV_DEBUG"] = "0"
    env["CARGO_PROFILE_TEST_DEBUG"] = "0"
    env["CARGO_INCREMENTAL"] = "0"
    env["PATH"] = f"/usr/bin:{env.get('PATH', '')}"
    return env


def touch_rs(work: Path) -> None:
    now = time.time()
    for rs in (work / "crates").rglob("*.rs"):
        os.utime(rs, (now, now))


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
    s.add_argument("variant")
    s.add_argument("dest", type=Path)
    s.add_argument("--probe", action="store_true")

    b = sub.add_parser("build")
    b.add_argument("variant")
    b.add_argument("out", type=Path)
    b.add_argument("--work-dir", type=Path, required=True)
    b.add_argument("--target-dir", type=Path, required=True)
    b.add_argument("--probe", action="store_true")

    c = sub.add_parser("check")
    c.add_argument("variant")
    c.add_argument("work_dir", type=Path)
    c.add_argument("target_dir", type=Path)
    c.add_argument("log_file", type=Path)

    args = parser.parse_args()
    if args.cmd == "stage":
        if args.dest.exists():
            shutil.rmtree(args.dest)
        work = copy_base(args.dest)
        layers = apply_variant(args.variant, work, probe=args.probe)
        print(f"staged {args.variant} (probe={args.probe}): {layers} -> {work}")
        return 0

    if args.cmd == "build":
        if args.work_dir.exists():
            shutil.rmtree(args.work_dir)
        work = copy_base(args.work_dir)
        layers = apply_variant(args.variant, work, probe=args.probe)
        args.target_dir.mkdir(parents=True, exist_ok=True)
        seed_target_cache(args.target_dir)
        tmp_dir = args.target_dir / "tmp"
        tmp_dir.mkdir(exist_ok=True)
        touch_rs(work)
        env = cargo_env(args.target_dir, tmp_dir)
        subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(args.target_dir / "debug/code-companion", args.out)
        print(f"built {args.variant} (probe={args.probe}) {layers}: {sha256_file(args.out)} {args.out}")
        return 0

    if args.cmd == "check":
        if args.work_dir.exists():
            shutil.rmtree(args.work_dir)
        work = copy_base(args.work_dir)
        layers = apply_variant(args.variant, work, probe=False)
        args.target_dir.mkdir(parents=True, exist_ok=True)
        seed_target_cache(args.target_dir)
        tmp_dir = args.target_dir / "tmp"
        tmp_dir.mkdir(exist_ok=True)
        touch_rs(work)
        env = cargo_env(args.target_dir, tmp_dir)
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        with args.log_file.open("w", encoding="utf-8") as log:
            log.write(f"variant: {args.variant}\nlayers: {layers}\n")
            for label, path in [("recovery.patch", PATCH_R51), ("attribution/candidate.patch", PATCH_ATTR), ("followup.patch", PATCH_FOLLOWUP)]:
                if path.is_file():
                    log.write(f"{label} sha256: {sha256_file(path)}\n")
            log.write("\n")
            log.flush()
            clippy_cmd = ["cargo", "clippy", "--workspace", "--all-targets", "--offline", "--locked", "--", "-D", "warnings"]
            log.write(f"$ {' '.join(clippy_cmd)}\n")
            log.flush()
            rc_clippy = subprocess.run(clippy_cmd, cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
            log.write(f"clippy exit={rc_clippy}\n\n")
            test_cmd = ["cargo", "test", "--workspace", "--offline", "--locked", "--no-fail-fast"]
            log.write(f"$ {' '.join(test_cmd)}\n")
            log.flush()
            rc_test = subprocess.run(test_cmd, cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
            log.write(f"test exit={rc_test}\n")
        print(f"variant={args.variant} clippy exit={rc_clippy} test exit={rc_test} log={args.log_file}")
        return rc_clippy or rc_test

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
