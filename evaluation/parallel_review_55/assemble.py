"""Deterministic Round 55 8-patch combined builder (Linux, disposable copies only).

Applies all 8 verified Stage 1 patches in the exact order verified in board #31:
  1. evaluation/capture_gaps/build.py -> apply_patches("candidate", work)
  2. evaluation/unfinished_recovery/recovery.patch
  3. evaluation/stage1_parallel/attribution/candidate.patch
  4. evaluation/stage1_parallel/attribution/followup_54/followup.patch
  5. evaluation/stage1_parallel/confirmation/candidate.patch (-p2 from code-companion-rs/)
  6. evaluation/stage1_parallel/acceptance/candidate.patch
  7. evaluation/stage1_parallel/writers/evidence/candidate.patch (resolving the known
     pre-existing server.rs:673/694 context conflict identically to parallel_review/assemble.py)
  8. evaluation/stage1_parallel/writers/followup_54/candidate.patch (publish.rs only)

Modes:
  plain         Plain combined build (no probes).
  writer-probe  Same combined tree, swapping ONLY publish.rs to writers/followup_54 probe variant.
  attr-probe    Same combined tree, injecting attribution/followup_54 TRIAL_PROBE pauses into
                editor.rs and checkpoint.rs (for overlap-probe and live/barrier tests).

Never modifies checkout sources, root docs, or prior evaluation folders.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EVAL = HERE.parent
REPO = EVAL.parent
RUST = REPO / "code-companion-rs"

CAP_BUILD = EVAL / "capture_gaps/build.py"
PATCH_R51 = EVAL / "unfinished_recovery/recovery.patch"
PATCH_ATTR = EVAL / "stage1_parallel/attribution/candidate.patch"
PATCH_ATTR_54 = EVAL / "stage1_parallel/attribution/followup_54/followup.patch"
PATCH_CONF = EVAL / "stage1_parallel/confirmation/candidate.patch"
PATCH_ACC = EVAL / "stage1_parallel/acceptance/candidate.patch"
PATCH_WRITERS = EVAL / "stage1_parallel/writers/evidence/candidate.patch"
PATCH_WRITERS_54 = EVAL / "stage1_parallel/writers/followup_54/candidate.patch"
WRITERS_54_BUILD = EVAL / "stage1_parallel/writers/followup_54/build.py"
ATTR_54_BUILD = EVAL / "stage1_parallel/attribution/followup_54/build.py"
SCORER_54 = EVAL / "stage1_parallel/confirmation/followup_54/human_score.py"
SCORER_54_PATCH = EVAL / "stage1_parallel/confirmation/followup_54/scorer.patch"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def record_inputs() -> dict[str, str]:
    items = [
        CAP_BUILD,
        EVAL / "capture_gaps/operations.rs",
        PATCH_R51,
        PATCH_ATTR,
        PATCH_ATTR_54,
        PATCH_CONF,
        PATCH_ACC,
        PATCH_WRITERS,
        PATCH_WRITERS_54,
        WRITERS_54_BUILD,
        ATTR_54_BUILD,
        SCORER_54,
        SCORER_54_PATCH,
        EVAL / "parallel_review/assemble.py",
        REPO / "code-companion-rs/target/release/code-companion",
    ]
    out: dict[str, str] = {}
    for p in items:
        if p.is_file():
            out[str(p.relative_to(REPO))] = sha256_file(p)
    return out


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
    # Stage repo-root .github/ and action.yml so round19_runtime workflow tests pass.
    if (REPO / "action.yml").is_file():
        shutil.copy2(REPO / "action.yml", dest_repo / "action.yml")
    if (REPO / ".github").is_dir():
        shutil.copytree(REPO / ".github", dest_repo / ".github")
    return work


def git_apply(work: Path, patch_bytes: bytes, depth: int = 1) -> None:
    subprocess.run(
        ["git", "apply", "--check", "--whitespace=error", f"-p{depth}", "-"],
        input=patch_bytes,
        cwd=work,
        check=True,
    )
    subprocess.run(
        ["git", "apply", "--whitespace=error", f"-p{depth}", "-"],
        input=patch_bytes,
        cwd=work,
        check=True,
    )


def resolve_writers_server_context(writer_bytes: bytes) -> tuple[bytes, str]:
    """Identical context resolution to evaluation/parallel_review/assemble.py."""
    replacements = [
        (b"@@ -673,6 +673,7 @@", b"@@ -673,8 +673,9 @@"),
        (b"@@ -694,6 +695,7 @@", b"@@ -694,8 +695,9 @@"),
        (
            b"+    pub(crate) observed_task_id: Option<String>,",
            b"     pub(crate) reservation_op_id: Option<String>,\n"
            b"     pub(crate) task_revision: Option<u64>,\n"
            b"+    pub(crate) observed_task_id: Option<String>,",
        ),
        (
            b"+            observed_task_id: None,",
            b"             reservation_op_id: None,\n"
            b"             task_revision: None,\n"
            b"+            observed_task_id: None,",
        ),
    ]
    resolved = writer_bytes
    for old, new in replacements:
        if resolved.count(old) != 1:
            raise ValueError(f"writer patch context unexpected for {old!r}: count={resolved.count(old)}")
        resolved = resolved.replace(old, new)

    diff_note = (
        "Pre-existing context merge on crates/cc-cli/src/server.rs:673/694\n"
        "(identical to evaluation/parallel_review/assemble.py):\n"
        "- @@ -673,6 +673,7 @@ -> @@ -673,8 +673,9 @@\n"
        "  added context lines: reservation_op_id: Option<String>, task_revision: Option<u64>,\n"
        "  before +pub(crate) observed_task_id: Option<String>,\n"
        "- @@ -694,6 +695,7 @@ -> @@ -694,8 +695,9 @@\n"
        "  added context lines: reservation_op_id: None, task_revision: None,\n"
        "  before +observed_task_id: None,\n"
    )
    return resolved, diff_note


def apply_8_patches(work: Path, merge_log: dict) -> list[str]:
    layers: list[str] = []

    # 1. capture_gaps candidate
    cap_mod = load_module("capture_build_55", CAP_BUILD)
    cap_mod.apply_patches("candidate", work)
    layers.append("1:capture_gaps:candidate")

    # 2. unfinished_recovery/recovery.patch
    git_apply(work, PATCH_R51.read_bytes(), depth=1)
    layers.append("2:unfinished_recovery/recovery.patch")

    # 3. attribution/candidate.patch
    git_apply(work, PATCH_ATTR.read_bytes(), depth=1)
    layers.append("3:stage1_parallel/attribution/candidate.patch")

    # 4. attribution/followup_54/followup.patch
    git_apply(work, PATCH_ATTR_54.read_bytes(), depth=1)
    layers.append("4:stage1_parallel/attribution/followup_54/followup.patch")

    # 5. confirmation/candidate.patch (-p2 from code-companion-rs/)
    git_apply(work, PATCH_CONF.read_bytes(), depth=2)
    layers.append("5:stage1_parallel/confirmation/candidate.patch (-p2)")

    # 6. acceptance/candidate.patch
    git_apply(work, PATCH_ACC.read_bytes(), depth=1)
    layers.append("6:stage1_parallel/acceptance/candidate.patch")

    # 7. writers/evidence/candidate.patch (check raw conflict first!)
    writer_bytes = PATCH_WRITERS.read_bytes()
    raw = subprocess.run(
        ["git", "apply", "--check", "--whitespace=error", "-"],
        input=writer_bytes,
        cwd=work,
        capture_output=True,
    )
    merge_log["raw_writer_check_exit"] = raw.returncode
    merge_log["raw_writer_check_stderr"] = raw.stderr.decode("utf-8", errors="replace")
    if raw.returncode == 0 or b"server.rs:673" not in raw.stderr:
        raise RuntimeError(
            f"unexpected raw writer patch state (rc={raw.returncode}): {merge_log['raw_writer_check_stderr']}"
        )
    server_before = (work / "crates/cc-cli/src/server.rs").read_text(encoding="utf-8")
    resolved_writer, diff_note = resolve_writers_server_context(writer_bytes)
    git_apply(work, resolved_writer, depth=1)
    server_after = (work / "crates/cc-cli/src/server.rs").read_text(encoding="utf-8")
    merge_log["context_resolution_note"] = diff_note
    merge_log["server_rs_before_sha256"] = hashlib.sha256(server_before.encode()).hexdigest()
    merge_log["server_rs_after_sha256"] = hashlib.sha256(server_after.encode()).hexdigest()

    # Record exact unified diff for server.rs around the writers patch
    import tempfile
    with tempfile.TemporaryDirectory(prefix="cc-r55-sdiff-", dir="/var/tmp") as td:
        pa = Path(td) / "a/crates/cc-cli/src/server.rs"
        pb = Path(td) / "b/crates/cc-cli/src/server.rs"
        pa.parent.mkdir(parents=True)
        pb.parent.mkdir(parents=True)
        pa.write_text(server_before, encoding="utf-8")
        pb.write_text(server_after, encoding="utf-8")
        ud = subprocess.run(
            ["diff", "-u", "a/crates/cc-cli/src/server.rs", "b/crates/cc-cli/src/server.rs"],
            cwd=td,
            capture_output=True,
            text=True,
        )
        merge_log["server_rs_writers_diff"] = ud.stdout
    layers.append("7:stage1_parallel/writers/evidence/candidate.patch (server.rs:673/694 context merge)")

    # 8. writers/followup_54/candidate.patch (crates/cc-core/src/publish.rs only)
    git_apply(work, PATCH_WRITERS_54.read_bytes(), depth=1)
    layers.append("8:stage1_parallel/writers/followup_54/candidate.patch")

    return layers


def apply_mode_variant(work: Path, mode: str) -> list[str]:
    extra: list[str] = []
    if mode == "plain":
        return extra
    if mode == "writer-probe":
        w54 = load_module("writers_54_build_55", WRITERS_54_BUILD)
        pub = work / "crates/cc-core/src/publish.rs"
        expected_plain = w54.build_followup_publish("followup-plain")
        actual = pub.read_text(encoding="utf-8")
        if actual != expected_plain:
            raise RuntimeError("publish.rs does not match writers/followup_54 followup-plain before probe swap!")
        pub.write_text(w54.build_followup_publish("followup-probe"), encoding="utf-8")
        extra.append("writers_54:followup-probe (publish.rs only)")
        return extra
    if mode == "attr-probe":
        a54 = load_module("attr_54_build_55", ATTR_54_BUILD)
        editor = work / "crates/cc-tools/src/editor.rs"
        storage = work / "crates/cc-storage/src/checkpoint.rs"
        for point, site in (
            ("write", 'if let Err(e) = cc_core::publish::replace_or_remove(workspace_root, target_path, before_bytes.as_deref(), Some(content.as_bytes()), "write") {'),
            ("replace", 'if let Err(e) = cc_core::publish::replace_or_remove(workspace_root, target_path, Some(original_text.as_bytes()), Some(new_text.as_bytes()), "replace") {'),
            ("undo", 'if let Err(err) = cc_core::publish::replace_or_remove(workspace_root, &entry.path, before_bytes.as_deref(), Some(previous_content.as_bytes()), "undo") {'),
            ("delete", 'if let Err(err) = cc_core::publish::replace_or_remove(workspace_root, &entry.path, before_bytes.as_deref(), None, "delete") {'),
        ):
            a54.replace_once(editor, site, a54.PAUSE.replace("SITE", point) + site, f"combined-probe:{point}")
        for point, site in (
            ("restart", 'cc_core::publish::replace_or_remove(&self.workspace_root, &full_path, observed.as_deref(), Some(&data.stdout), "restart")?;'),
            ("remove", 'cc_core::publish::replace_or_remove(&self.workspace_root, &full_path, observed.as_deref(), None, "remove")?;'),
        ):
            a54.replace_once(storage, site, a54.PAUSE.replace("SITE", point) + site, f"combined-probe:{point}")
        extra.append("attribution_54:TRIAL_PROBE (combined editor.rs + checkpoint.rs publish sites)")
        return extra
    raise ValueError(f"unknown mode: {mode}")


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


def touch_rs(work: Path) -> None:
    now = time.time()
    for rs in (work / "crates").rglob("*.rs"):
        os.utime(rs, (now, now))


def tree_inputs_sha256(work: Path) -> tuple[str, int]:
    files = sorted(
        p for p in work.rglob("*")
        if p.is_file() and "target" not in p.parts and "__pycache__" not in p.parts
    )
    h = hashlib.sha256()
    for p in files:
        rel = str(p.relative_to(work))
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(sha256_file(p).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest(), len(files)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("stage")
    s.add_argument("--mode", choices=["plain", "writer-probe", "attr-probe"], required=True)
    s.add_argument("--dest", type=Path, required=True)
    s.add_argument("--meta-out", type=Path, default=None)

    b = sub.add_parser("build")
    b.add_argument("--mode", choices=["plain", "writer-probe", "attr-probe"], required=True)
    b.add_argument("--work-dir", type=Path, required=True)
    b.add_argument("--target-dir", type=Path, required=True)
    b.add_argument("--out-bin", type=Path, required=True)
    b.add_argument("--meta-out", type=Path, default=None)

    args = ap.parse_args()

    if args.cmd == "stage":
        if args.dest.exists():
            shutil.rmtree(args.dest)
        work = copy_base(args.dest)
        merge_log: dict = {}
        layers = apply_8_patches(work, merge_log)
        extra = apply_mode_variant(work, args.mode)
        t_sha, t_count = tree_inputs_sha256(work)
        meta = {
            "mode": args.mode,
            "layers": layers + extra,
            "tree_inputs_sha256": t_sha,
            "tree_file_count": t_count,
            "inputs_sha256": record_inputs(),
            "merge_log": merge_log,
        }
        if args.meta_out:
            args.meta_out.parent.mkdir(parents=True, exist_ok=True)
            args.meta_out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(f"staged mode={args.mode} files={t_count} tree_sha256={t_sha} dest={args.dest}")
        return 0

    if args.cmd == "build":
        if args.work_dir.exists():
            shutil.rmtree(args.work_dir)
        work = copy_base(args.work_dir)
        merge_log = {}
        layers = apply_8_patches(work, merge_log)
        extra = apply_mode_variant(work, args.mode)
        t_sha, t_count = tree_inputs_sha256(work)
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
        built = args.target_dir / "debug/code-companion"
        args.out_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(built, args.out_bin)
        bin_sha = sha256_file(args.out_bin)
        meta = {
            "mode": args.mode,
            "binary_path": str(args.out_bin),
            "binary_sha256": bin_sha,
            "layers": layers + extra,
            "tree_inputs_sha256": t_sha,
            "tree_file_count": t_count,
            "inputs_sha256": record_inputs(),
            "merge_log": merge_log,
        }
        if args.meta_out:
            args.meta_out.parent.mkdir(parents=True, exist_ok=True)
            args.meta_out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(f"built mode={args.mode} sha256={bin_sha} tree_sha256={t_sha} out={args.out_bin}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
