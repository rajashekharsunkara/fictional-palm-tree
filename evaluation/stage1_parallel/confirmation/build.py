"""Build the candidate and single-guard fault controls in private disposable copies.

The shared checkout is strictly read-only. Uses CARGO_BUILD_JOBS=2, CC=/usr/bin/gcc,
CXX=/usr/bin/g++, and private temporary source copies cleaned up after each command.

    python3 -B build.py build                       # candidate binary
    python3 -B build.py build --fault hidden        # one guard disabled, disposable
    python3 -B build.py build-all                   # candidate + all fault controls
    python3 -B build.py check-copy -- <cargo args>  # clean second copy + cargo command
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from fixture import pick_temp_parent

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
WORK = HERE / ".build"
GOAL = "code-companion-rs/crates/cc-cli/src/trial/linux/goal.rs"
BASE_SHA = "7f19b9b4c2ce5549e261448ecf4492d1a833b97c885769ea9efc138e7f5c7e33"

# Each fault removes exactly one guard from the patched goal.rs.
FAULTS = {
    "extra-input": (
        "if open {\n            more == PASTE_END\n        } else {\n            more.is_empty()\n        },",
        "true || (open && more == PASTE_END),",
    ),
    "hidden": (
        "!note.chars().any(hides_text),",
        "true || !note.chars().any(hides_text),",
    ),
    "extra-invisible": (
        ") || extra_hidden(c)",
        ") || (false && extra_hidden(c))",
    ),
    "nested-paste": (
        'ensure!(!in_paste, "Nested paste marker. Nothing recorded.");',
        'let _ = in_paste;',
    ),
    "unmatched-end": (
        'ensure!(in_paste, "Unmatched paste end marker. Nothing recorded.");',
        'let _ = in_paste;',
    ),
    "hangup-prompt": (
        "revents.contains(PollFlags::IN)\n            && !revents.contains(PollFlags::ERR)\n            && !revents.contains(PollFlags::NVAL),",
        "true || revents.contains(PollFlags::IN),",
    ),
    "hangup-pending": (
        "(!revents.contains(PollFlags::HUP) || revents.contains(PollFlags::IN)),",
        "true || revents.contains(PollFlags::IN),",
    ),
    "context-recheck": (
        "check_context()? == work",
        "true || check_context()? == work",
    ),
    "original-recheck": (
        '&& sha256_hex(&read_file(dir, "original")?) == task.baseline,',
        "&& true,",
    ),
    "pretyped-flush": (
        "tcsetattr(&input, OptionalActions::Flush, &quiet)?;",
        "tcsetattr(&input, OptionalActions::Now, &quiet)?;",
    ),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_env(temp_parent, target_dir=None):
    env = dict(os.environ)
    env["CARGO_BUILD_JOBS"] = "2"
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/gcc"
    # Ensure `/usr/bin/cc` takes precedence over any broken user-local `cc` wrapper.
    env["PATH"] = "/usr/bin:" + env.get("PATH", "")
    env["TMPDIR"] = str(temp_parent)
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def copy_sources(dest):
    source = REPO / "code-companion-rs"
    shutil.copytree(
        source,
        dest / "code-companion-rs",
        ignore=shutil.ignore_patterns("target", ".code-companion"),
    )
    wf_src = REPO / ".github" / "workflows"
    if wf_src.is_dir():
        shutil.copytree(wf_src, dest / ".github" / "workflows")
        wf_files = sorted(
            (p for p in (dest / ".github" / "workflows").rglob("*") if p.is_file()),
            key=lambda p: str(p.relative_to(dest)),
        )
        wf_listing = "".join(f"{digest(p)}  {p.relative_to(dest)}\n" for p in wf_files)
        (HERE / "evidence").mkdir(exist_ok=True)
        wf_manifest = HERE / "evidence/workflows.sha256"
        if wf_manifest.exists():
            if set(wf_manifest.read_text().splitlines()) != set(wf_listing.splitlines()):
                sys.exit("working .github/workflows drifted from evidence/workflows.sha256")
        else:
            wf_manifest.write_text(wf_listing)
    inputs = sorted(
        (p for p in (dest / "code-companion-rs").rglob("*") if p.is_file()),
        key=lambda p: str(p.relative_to(dest)),
    )
    listing = "".join(f"{digest(p)}  {p.relative_to(dest)}\n" for p in inputs)
    (HERE / "evidence").mkdir(exist_ok=True)
    existing = HERE / "evidence/inputs.sha256"
    if existing.exists():
        # Compare as sets of "<sha>  <path>" entries so sorting conventions match.
        old_lines = set(existing.read_text().splitlines())
        new_lines = set(listing.splitlines())
        if old_lines != new_lines:
            sys.exit(
                f"working code-companion-rs sources drifted from evidence/inputs.sha256 "
                f"(removed={len(old_lines - new_lines)}, added={len(new_lines - old_lines)})"
            )
    else:
        existing.write_text(listing)


def prepare(copy_dir, fault=None):
    if digest(REPO / GOAL) != BASE_SHA:
        sys.exit("working goal.rs changed since the patch was made; re-check before building")
    copy_sources(copy_dir)
    patch = str(HERE / "candidate.patch")
    subprocess.run(
        ["git", "apply", "--check", "--whitespace=error", patch],
        cwd=copy_dir,
        check=True,
    )
    subprocess.run(["git", "apply", "--verbose", patch], cwd=copy_dir, check=True)
    if digest(copy_dir / GOAL) == BASE_SHA:
        sys.exit("patch reported success but changed nothing")
    if fault:
        old, new = FAULTS[fault]
        text = (copy_dir / GOAL).read_text()
        if text.count(old) != 1:
            sys.exit(f"fault {fault} is missing or ambiguous (count={text.count(old)})")
        (copy_dir / GOAL).write_text(text.replace(old, new, 1))
    return copy_dir / "code-companion-rs"


def build_one(fault=None, keep_target=True):
    temp_parent = pick_temp_parent()
    with tempfile.TemporaryDirectory(prefix="cc-a2-src-", dir=str(temp_parent)) as tmp:
        copy_dir = Path(tmp)
        root = prepare(copy_dir, fault)
        target_dir = WORK / "target" if keep_target else copy_dir / "target"
        env = build_env(temp_parent, target_dir)
        run = subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=root,
            env=env,
        )
        if run.returncode:
            return run.returncode, None
        label = f"fault-{fault}" if fault else "candidate"
        out = WORK / "bin" / f"code-companion-{label}"
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target_dir / "debug/code-companion", out)
        sha = digest(out)
        print(f"{sha}  {out.relative_to(HERE)}")
        return 0, sha


def run_check_copy(cargo_args, use_shared_target=False):
    temp_parent = pick_temp_parent()
    with tempfile.TemporaryDirectory(prefix="cc-a2-check-", dir=str(temp_parent)) as tmp:
        copy_dir = Path(tmp)
        root = prepare(copy_dir, fault=None)
        if use_shared_target:
            # Ensure workspace crates rebuild with this live copy's CARGO_MANIFEST_DIR
            # (deps stay cached in .build/target; only cc-* crates recompile).
            for rs in (root / "crates").rglob("*.rs"):
                os.utime(rs, None)
        target_dir = WORK / "target" if use_shared_target else copy_dir / "target"
        env = build_env(temp_parent, target_dir)
        if not cargo_args:
            sys.exit("expected cargo arguments after --")
        run = subprocess.run(["cargo", *cargo_args], cwd=root, env=env)
        return run.returncode


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["build", "build-all", "check-copy", "patch-check"])
    parser.add_argument("--fault", choices=sorted(FAULTS))
    parser.add_argument("--fresh-target", action="store_true")
    parser.add_argument("rest", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.action == "patch-check":
        temp_parent = pick_temp_parent()
        with tempfile.TemporaryDirectory(prefix="cc-a2-patch-", dir=str(temp_parent)) as tmp:
            prepare(Path(tmp), args.fault)
        print("patch-check ok")
        return 0
    if args.action == "build":
        code, _ = build_one(args.fault)
        return code
    if args.action == "build-all":
        manifest = {}
        code, sha = build_one(None)
        if code:
            return code
        manifest["candidate"] = sha
        for name in sorted(FAULTS):
            code, sha = build_one(name)
            if code:
                return code
            manifest[f"fault-{name}"] = sha
        out = HERE / "evidence/binaries.sha256"
        out.write_text(
            "".join(
                f"{sha}  .build/bin/code-companion-{label}\n"
                for label, sha in manifest.items()
            )
        )
        return 0
    rest = args.rest
    if rest and rest[0] == "--":
        rest = rest[1:]
    return run_check_copy(rest, use_shared_target=not args.fresh_target)


if __name__ == "__main__":
    sys.exit(main())
