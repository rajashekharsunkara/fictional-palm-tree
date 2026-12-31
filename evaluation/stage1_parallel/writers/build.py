"""Deterministic disposable /var/tmp builder for Agent 1 publication candidate and controls.

Usage:
  python3 -B evaluation/stage1_parallel/writers/build.py patch <out.patch>
  python3 -B evaluation/stage1_parallel/writers/build.py check <out_log>
  python3 -B evaluation/stage1_parallel/writers/build.py build <mode> <out_bin>

Modes:
  baseline-probe          Unmodified Round 42 + 6 pre-mutation probe pauses.
  candidate-plain         Full candidate.patch, zero probe pauses.
  candidate-probe         Full candidate.patch + probe pauses (route, detached, post_seal, rollback, pre_fchmod_restore, installed, marker, dirsync).
  ctrl-no-post-check      Disables post-swap/post-move identity, mode, bytes, and privacy check.
  ctrl-destructive-unlink Replaces RENAME_NOREPLACE removal displacement with unlinkat (destroys shared inode).
  ctrl-unsealed           Disables 0400 inode sealing and seal audit.
  ctrl-unguarded-mode     Disables sealed_by_us + pinned-identity + 0400 recheck before rollback fchmod.
  ctrl-no-live-recheck    Disables live stage_stamp/after_bytes recheck before rollback exchange.
  ctrl-unbounded          Disables open-writer probe, per-file quota audit, and total archive byte quota.
  ctrl-leaky              Disables ENFORCE_PRIVACY checks.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
SRC_ROOT = REPO_ROOT / "code-companion-rs"

MODES = {
    "baseline-probe",
    "candidate-plain",
    "candidate-probe",
    "ctrl-no-post-check",
    "ctrl-destructive-unlink",
    "ctrl-unsealed",
    "ctrl-unguarded-mode",
    "ctrl-no-live-recheck",
    "ctrl-unbounded",
    "ctrl-leaky",
}

PAUSE_BODY = r'''
    if let Some(base) = std::env::var_os("TRIAL_PROBE") {
        let dir = std::path::Path::new(&base);
        if dir.join("armed").exists()
            && std::fs::read_to_string(dir.join("armed")).is_ok_and(|s| {
                let s = s.trim();
                s == _name
                    || (s.is_empty()
                        && !matches!(
                            _name,
                            "detached" | "post_seal" | "installed" | "rollback" | "pre_fchmod_restore" | "marker" | "dirsync"
                        ))
            })
        {
            std::fs::write(dir.join("entered"), _name).unwrap();
            let start = std::time::Instant::now();
            while !dir.join("resume").exists() {
                assert!(start.elapsed().as_secs() < 15, "probe was not released");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
'''

BASELINE_PAUSE_SNIPPET = r'''
        if let Some(base) = std::env::var_os("TRIAL_PROBE") {
            let dir = std::path::Path::new(&base);
            if dir.join("armed").exists() {
                std::fs::write(dir.join("entered"), "{point}").unwrap();
                let start = std::time::Instant::now();
                while !dir.join("resume").exists() {
                    assert!(start.elapsed().as_secs() < 15, "probe was not released");
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }
'''


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:60]!r}, found {count}")
    return text.replace(old, new)


def replace_region(text: str, start: str, end: str, replacement: str) -> str:
    s = text.index(start)
    e = text.index(end) + len(end)
    return text[:s] + replacement + text[e:]


def inject_file(path: Path, old: str, new: str) -> None:
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}:{old[:40]}"))


def build_publish_source(mode: str) -> str:
    body = (HERE / "publish.rs").read_text()
    if mode != "candidate-plain":
        body = replace_once(body, "/* PAUSE */", PAUSE_BODY, "PAUSE")

    if mode == "ctrl-no-post-check":
        body = replace_region(
            body,
            "/* POST_CHECK_START */",
            "/* POST_CHECK_END */",
            "let _ = (&moved_bytes, &moved_meta); // negative control: post-swap check disabled",
        )
    elif mode == "ctrl-destructive-unlink":
        body = replace_region(
            body,
            "/* NO_UNLINK_REMOVE_START */",
            "/* NO_UNLINK_REMOVE_END */",
            "unlinkat_name(&parent_fd, leaf.as_str())?;\n            (false, false)",
        )
    elif mode == "ctrl-unsealed":
        body = replace_region(
            body,
            "/* SEAL_INODE_START */",
            "/* SEAL_INODE_END */",
            "let _ = &moved; // negative control: 0400 sealing disabled",
        )
        body = replace_region(
            body,
            "/* AUDIT_SEAL_START */",
            "/* AUDIT_SEAL_END */",
            "// negative control: seal audit disabled",
        )
    elif mode == "ctrl-unguarded-mode":
        body = replace_region(
            body,
            "/* GUARDED_MODE_START */",
            "/* GUARDED_MODE_END */",
            "// negative control: unconditional fchmod without sealed_by_us/identity/0400 recheck\n"
            "        let _ = (stamp, sealed_by_us);\n"
            "        boundary(\"pre_fchmod_restore\");\n"
            "        let _ = fchmod_mode(original, permissions);\n"
            "        let _ = original.sync_all();",
        )
    elif mode == "ctrl-no-live-recheck":
        body = replace_region(
            body,
            "/* LIVE_RECHECK_START */",
            "/* LIVE_RECHECK_END */",
            "let live_still_ours = true; // negative control: live-path recheck disabled",
        )
    elif mode == "ctrl-unbounded":
        body = replace_region(
            body,
            "/* AUDIT_WRITER_START */",
            "/* AUDIT_WRITER_END */",
            "// negative control: open-writer audit disabled",
        )
        body = replace_region(
            body,
            "/* AUDIT_QUOTA_START */",
            "/* AUDIT_QUOTA_END */",
            "// negative control: per-file quota audit disabled",
        )
        body = replace_region(
            body,
            "/* TOTAL_QUOTA_START */",
            "/* TOTAL_QUOTA_END */",
            "// negative control: total archive byte quota disabled",
        )
    elif mode == "ctrl-leaky":
        body = replace_region(
            body,
            "/* PRIVACY_FLAG_START */",
            "/* PRIVACY_FLAG_END */",
            "const ENFORCE_PRIVACY: bool = false;",
        )
    return body


def apply_baseline_probe(crates: Path) -> None:
    editor = crates / "cc-tools/src/editor.rs"
    storage = crates / "cc-storage/src/checkpoint.rs"
    for point, site in (
        ("write", "if let Err(e) = fs::write(target_path, content) {"),
        ("replace", "if let Err(e) = fs::write(target_path, new_text) {"),
        ("undo", "if let Err(err) = fs::write(&entry.path, &previous_content) {"),
        ("delete", "if let Err(err) = fs::remove_file(&entry.path) {"),
    ):
        inject_file(editor, site, BASELINE_PAUSE_SNIPPET.replace("{point}", point) + site)
    inject_file(
        storage,
        "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
        BASELINE_PAUSE_SNIPPET.replace("{point}", "restart")
        + "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
    )
    inject_file(
        storage,
        "            fs::remove_file(&full_path)?;\n            removed = true;",
        BASELINE_PAUSE_SNIPPET.replace("{point}", "remove")
        + "            fs::remove_file(&full_path)?;\n            removed = true;",
    )


def apply_candidate(crates: Path, mode: str) -> None:
    # 1. Single reusable cc-core::publish module (pure libc; zero Cargo.toml/Cargo.lock changes).
    (crates / "cc-core/src/publish.rs").write_text(build_publish_source(mode))
    inject_file(
        crates / "cc-core/src/lib.rs",
        "pub mod policy;\n",
        "pub mod policy;\npub mod publish;\n",
    )

    # 2. Thread observed_task_id + operation_id into cc_core::publish::enter_op.
    inject_file(
        crates / "cc-cli/src/main.rs",
        "    let observer = if let Some(id) = args.observe_task {",
        "    let observed_task_id = args.observe_task.clone();\n    let observer = if let Some(id) = args.observe_task {",
    )
    inject_file(
        crates / "cc-cli/src/main.rs",
        "            server.observer = observer;",
        "            server.observer = observer;\n            server.observed_task_id = observed_task_id;",
    )
    server = crates / "cc-cli/src/server.rs"
    inject_file(
        server,
        "    pub(crate) operation_id: Option<String>,",
        "    pub(crate) operation_id: Option<String>,\n    pub(crate) observed_task_id: Option<String>,",
    )
    inject_file(
        server,
        "            operation_id: None,",
        "            operation_id: None,\n            observed_task_id: None,",
    )
    inject_file(
        server,
        "            tokio::task::block_in_place(|| {\n                tokio::runtime::Handle::current()\n                    .block_on(call.dispatch_tool(&client_id, &name, args))\n            })",
        """            tokio::task::block_in_place(|| {
                let _pub_op = cc_core::publish::enter_op(
                    call.observed_task_id
                        .clone()
                        .zip(observed.as_ref().map(|(_, id)| id.clone())),
                );
                tokio::runtime::Handle::current()
                    .block_on(call.dispatch_tool(&client_id, &name, args))
            })""",
    )

    # 3. Route editor.rs writes/replaces/undo/delete through cc_core::publish::replace_or_remove.
    editor = crates / "cc-tools/src/editor.rs"
    inject_file(
        editor,
        "        let before = fs::read_to_string(&entry.path).ok();",
        "        let before_bytes = fs::read(&entry.path).ok();\n        let before = before_bytes.as_deref().and_then(|b| std::str::from_utf8(b).ok()).map(str::to_string);",
    )
    inject_file(
        editor,
        "if let Err(err) = fs::remove_file(&entry.path) {",
        'if let Err(err) = cc_core::publish::replace_or_remove(workspace_root, &entry.path, before_bytes.as_deref(), None, "delete") {',
    )
    inject_file(
        editor,
        "if let Err(err) = fs::write(&entry.path, &previous_content) {",
        'if let Err(err) = cc_core::publish::replace_or_remove(workspace_root, &entry.path, before_bytes.as_deref(), Some(previous_content.as_bytes()), "undo") {',
    )
    inject_file(
        editor,
        """    let before = if target_path.is_file() {
        fs::read_to_string(target_path).ok()
    } else {
        None
    };""",
        """    let before_bytes = if target_path.is_file() {
        fs::read(target_path).ok()
    } else {
        None
    };
    let before = before_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_string);""",
    )
    inject_file(
        editor,
        "if let Err(e) = fs::write(target_path, content) {",
        'if let Err(e) = cc_core::publish::replace_or_remove(workspace_root, target_path, before_bytes.as_deref(), Some(content.as_bytes()), "write") {',
    )
    inject_file(
        editor,
        "if let Err(e) = fs::write(target_path, new_text) {",
        'if let Err(e) = cc_core::publish::replace_or_remove(workspace_root, target_path, Some(original_text.as_bytes()), Some(new_text.as_bytes()), "replace") {',
    )

    # 4. Route checkpoint.rs restore_file_inner and batch restore_checkpoint through cc_core::publish.
    storage = crates / "cc-storage/src/checkpoint.rs"
    inject_file(
        storage,
        """                fs::remove_file(&full_path)?;
                if let Some(parent) = Path::new(&rel).parent() {""",
        """                if meta.file_type().is_symlink() {
                    fs::remove_file(&full_path)?;
                } else {
                    let observed = fs::read(&full_path).ok();
                    cc_core::publish::replace_or_remove(
                        &self.workspace_root,
                        &full_path,
                        observed.as_deref(),
                        None,
                        "batch_remove",
                    )?;
                }
                if let Some(parent) = Path::new(&rel).parent() {""",
    )
    inject_file(
        storage,
        """        // Restore only the non-nested-git files from the target checkpoint index.
        if !restored_files.is_empty() {
            self.checkout_index_paths(&self.index_file, &restored_files)?;
        }""",
        """        // Restore only the non-nested-git files from the target checkpoint index.
        if !restored_files.is_empty() {
            let mut symlink_fallbacks = Vec::new();
            for rel in &restored_files {
                let ls_stage = self.run_git_checked(&self.index_file, ["ls-files", "-s", "-z", "--", rel])?;
                let stage_text = String::from_utf8_lossy(&ls_stage.stdout);
                if stage_text.starts_with("120000 ") {
                    symlink_fallbacks.push(rel.clone());
                    continue;
                }
                let full_path = self.workspace_root.join(rel);
                if let Some(parent) = full_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let observed = fs::read(&full_path).ok();
                let blob = format!("{commit_id}:{rel}");
                let data = self.run_git_checked(&self.index_file, ["cat-file", "blob", &blob])?;
                cc_core::publish::replace_or_remove(
                    &self.workspace_root,
                    &full_path,
                    observed.as_deref(),
                    Some(&data.stdout),
                    "batch_restore",
                )?;
            }
            if !symlink_fallbacks.is_empty() {
                self.checkout_index_paths(&self.index_file, &symlink_fallbacks)?;
            }
        }""",
    )
    inject_file(
        storage,
        "let validate = || {",
        "let observed = fs::read(&full_path).ok();\n        let validate = || {",
    )
    inject_file(
        storage,
        "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
        """let blob = format!("{commit_id}:{normalized}");
                let data = self.run_git_checked(&tmp_index, ["cat-file", "blob", &blob])?;
                cc_core::publish::replace_or_remove(&self.workspace_root, &full_path, observed.as_deref(), Some(&data.stdout), "restart")?;""",
    )
    inject_file(
        storage,
        "            fs::remove_file(&full_path)?;\n            removed = true;",
        '            cc_core::publish::replace_or_remove(&self.workspace_root, &full_path, observed.as_deref(), None, "remove")?;\n            removed = true;',
    )


def prepare_workspace(work: Path) -> None:
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(SRC_ROOT / f, work / f)
    shutil.copytree(SRC_ROOT / "crates", work / "crates")


def copy_debug_cache(work: Path) -> Path:
    target = work / "target/debug"
    target.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(
            ["cp", "-a", "--reflink=auto", str(SRC_ROOT / "target/debug" / folder), str(target / folder)],
            check=True,
        )
    return work / "target"


def build_env(target_dir: Path) -> dict:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env.setdefault("CC", "/usr/bin/gcc")
    env.setdefault("CXX", "/usr/bin/g++")
    env["CARGO_BUILD_JOBS"] = os.environ.get("CARGO_BUILD_JOBS", "2")
    return env


def touch_sources(crates: Path) -> None:
    for rs in crates.glob("*/src/**/*.rs"):
        rs.touch()


def export_patch(out_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="cc-w1-diff-", dir="/var/tmp") as tmp:
        root = Path(tmp)
        orig = root / "orig"
        mod = root / "mod"
        orig.mkdir()
        mod.mkdir()
        shutil.copytree(SRC_ROOT / "crates", orig / "crates")
        shutil.copytree(SRC_ROOT / "crates", mod / "crates")
        apply_candidate(mod / "crates", "candidate-plain")
        proc = subprocess.run(
            ["diff", "-ruN", "orig/crates", "mod/crates"],
            cwd=root,
            capture_output=True,
            text=True,
        )
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"diff failed: {proc.stderr}")
        lines = []
        for line in proc.stdout.splitlines():
            if line.startswith("diff -ruN "):
                parts = line.split()
                a_rel = parts[2].removeprefix("orig/")
                b_rel = parts[3].removeprefix("mod/")
                lines.append(f"diff --git a/{a_rel} b/{b_rel}")
                if not (orig / a_rel).exists() and (mod / b_rel).exists():
                    lines.append("new file mode 100644")
            elif line.startswith("--- orig/"):
                a_rel = line[len("--- orig/"):].split("\t", 1)[0]
                if not (orig / a_rel).exists():
                    lines.append("--- /dev/null")
                else:
                    lines.append(f"--- a/{a_rel}")
            elif line.startswith("+++ mod/"):
                b_rel = line[len("+++ mod/"):].split("\t", 1)[0]
                lines.append(f"+++ b/{b_rel}")
            elif line.startswith("--- /dev/null"):
                lines.append("--- /dev/null")
            else:
                lines.append(line.rstrip(" ") if line == " " else line)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("\n".join(lines) + "\n")


def run_check(out_log: Path) -> None:
    patch_file = HERE / "evidence/candidate.patch"
    if not patch_file.is_file():
        export_patch(patch_file)
    with tempfile.TemporaryDirectory(prefix="cc-w1-check-", dir="/var/tmp") as tmp:
        outer = Path(tmp)
        # Copy required repo-level fixtures referenced by round8/round19 tests (read-only copies).
        if (REPO_ROOT / ".github").is_dir():
            shutil.copytree(REPO_ROOT / ".github", outer / ".github")
        work = outer / "code-companion-rs"
        work.mkdir()
        prepare_workspace(work)
        if (SRC_ROOT / "action.yml").is_file():
            shutil.copy2(SRC_ROOT / "action.yml", work / "action.yml")
        if (SRC_ROOT / ".github").is_dir():
            shutil.copytree(SRC_ROOT / ".github", work / ".github")
        if (SRC_ROOT / "scripts").is_dir():
            shutil.copytree(SRC_ROOT / "scripts", work / "scripts")
        # Verify clean application onto a second untouched copy via git apply --check --whitespace=error.
        chk = subprocess.run(
            ["git", "apply", "--check", "--whitespace=error", str(patch_file.resolve())],
            cwd=work,
            capture_output=True,
            text=True,
        )
        if chk.returncode != 0:
            raise RuntimeError(f"git apply --check failed:\n{chk.stderr}")
        subprocess.run(
            ["git", "apply", "--whitespace=error", str(patch_file.resolve())],
            cwd=work,
            check=True,
        )
        target_dir = copy_debug_cache(work)
        touch_sources(work / "crates")
        env = build_env(target_dir)
        # Keep real HOME for Landlock toolchain reads; isolate config and TMPDIR outside any .git.
        cfg_dir = outer / "config"
        cfg_dir.mkdir(mode=0o700)
        env["CODE_COMPANION_CONFIG_DIR"] = str(cfg_dir)
        env["TMPDIR"] = str(outer)
        # round19_runtime resolves repo_root via parent of CARGO_MANIFEST_DIR -> outer/code-companion-rs/action.yml
        if (REPO_ROOT / "action.yml").is_file() and not (work / "action.yml").exists():
            shutil.copy2(REPO_ROOT / "action.yml", work / "action.yml")

        parts = ["=== git apply --check --whitespace=error: OK ==="]
        clippy = subprocess.run(
            ["cargo", "clippy", "--workspace", "--all-targets", "--offline", "--locked", "--", "-D", "warnings"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        parts.append(f"=== cargo clippy exit={clippy.returncode} ===")
        parts.append(clippy.stdout + clippy.stderr)
        if clippy.returncode != 0:
            out_log.write_text("\n".join(parts).replace(str(Path.home()), "<HOME>"))
            raise RuntimeError(f"clippy failed:\n{clippy.stderr[-2000:]}")

        tests = subprocess.run(
            ["cargo", "test", "--workspace", "--offline", "--locked", "--no-fail-fast"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
        )
        parts.append(f"=== cargo test exit={tests.returncode} ===")
        parts.append(tests.stdout + tests.stderr)
        sanitized = "\n".join(parts).replace(str(Path.home()), "<HOME>").replace(str(outer), "<TMP>")
        out_log.parent.mkdir(parents=True, exist_ok=True)
        out_log.write_text(sanitized)
        if tests.returncode != 0:
            raise RuntimeError(f"cargo test failed (exit {tests.returncode}); see {out_log}")


def compile_mode(mode: str, out_bin: Path) -> None:
    if mode not in MODES:
        raise ValueError(f"Unknown mode {mode}; expected one of {sorted(MODES)}")
    with tempfile.TemporaryDirectory(prefix=f"cc-w1-{mode}-", dir="/var/tmp") as tmp:
        work = Path(tmp)
        prepare_workspace(work)
        if mode == "baseline-probe":
            apply_baseline_probe(work / "crates")
        else:
            apply_candidate(work / "crates", mode)
        target_dir = copy_debug_cache(work)
        touch_sources(work / "crates")
        env = build_env(target_dir)
        subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        out_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target_dir / "debug/code-companion", out_bin)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "patch":
        export_patch(Path(sys.argv[2]))
    elif cmd == "check":
        run_check(Path(sys.argv[2]))
    elif cmd == "build":
        compile_mode(sys.argv[2], Path(sys.argv[3]))
    else:
        raise SystemExit(f"unknown subcommand: {cmd}")
