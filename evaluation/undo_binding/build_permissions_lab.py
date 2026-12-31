"""Build disposable Round 41/42 guarded rollback-permission lab binaries in /var/tmp.

NEVER modifies shipped crates or creates temporary files inside code-companion-rs/.
Integrates Round 42's `sealed_by_us` guarded permission restoration
(`evaluation/round42_review/permissions.py`) into a disposable copy of the Round 41
backend (`evaluation/bounded_retention/retain.rs`) compiled against the current
code-companion-rs/ crates in /var/tmp using copy-on-write debug caches.

Modes:
- guarded_plain: Round 41 + Round 42 `sealed_by_us` guard, no timing pauses.
- guarded_probe: Round 41 + Round 42 `sealed_by_us` guard + `TRIAL_PROBE` pause points
  (supports both legacy `armed`/`entered`/`resume` and multi-stage `armed.<name>` /
  `entered.<name>` / `resume.<name>`, including `rollback_pre_check` and
  `rollback_toctou`).
- guarded_timing: Round 41 + Round 42 `sealed_by_us` guard + pause hooks ONLY at
  `publish`/`rollback` to enter the post-seal rollback branch, followed by unpaused
  `Instant::now()` nanosecond measurement of the live-0400 and check-to-change windows
  written to `ROLLBACK_TIMING_LOG` when set.
- unguarded_probe: Negative control — original Round 41 without `sealed_by_us` guard.
- no_mode_recheck_probe: Negative control — `sealed_by_us` guard kept, but the
  `current.mode() & 0o7777 == SEALED_MODE` recheck before `fchmod` is disabled.
- guarded_unsealed: Negative control — guarded overlay with `0400` sealing disabled.
- guarded_unbounded: Negative control — guarded overlay with open-writer/quota checks disabled.
- guarded_leaky: Negative control — guarded overlay with privacy checks disabled.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RUST_ROOT = REPO / "code-companion-rs"
R41_RETAIN = REPO / "evaluation/bounded_retention/retain.rs"

LAB_OP_RS = r'''//! Disposable lab-only request-scoped durable operation binding.
use std::cell::RefCell;

thread_local! {
    static CURRENT: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

pub struct Guard(Option<(String, String)>);

impl Drop for Guard {
    fn drop(&mut self) {
        CURRENT.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

pub fn enter(pair: Option<(String, String)>) -> Guard {
    CURRENT.with(|slot| Guard(slot.replace(pair)))
}

pub fn current() -> Option<(String, String)> {
    CURRENT.with(|slot| slot.borrow().clone())
}
'''

PAUSE_BODY = r'''
    if let Some(base) = std::env::var_os("TRIAL_PROBE") {
        let dir = std::path::Path::new(&base);
        let named_armed = dir.join(format!("armed.{_name}"));
        if named_armed.exists() {
            std::fs::write(dir.join(format!("entered.{_name}")), _name).unwrap();
            let start = std::time::Instant::now();
            let named_resume = dir.join(format!("resume.{_name}"));
            while !named_resume.exists() {
                assert!(start.elapsed().as_secs() < 15, "named probe {_name} was not released");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        } else if dir.join("armed").exists()
            && std::fs::read_to_string(dir.join("armed")).is_ok_and(|s| {
                s == _name
                    || (s.is_empty()
                        && !matches!(
                            _name,
                            "detached"
                                | "installed"
                                | "publish"
                                | "rollback"
                                | "rollback_pre_check"
                                | "rollback_toctou"
                                | "marker"
                                | "dirsync"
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

VALID_MODES = (
    "guarded_plain",
    "guarded_probe",
    "guarded_timing",
    "unguarded_probe",
    "no_mode_recheck_probe",
    "guarded_unsealed",
    "guarded_unbounded",
    "guarded_leaky",
)


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:50]!r}, found {count}")
    return text.replace(old, new)


def replace_region(text: str, start_marker: str, end_marker: str, replacement: str) -> str:
    s = text.index(start_marker)
    e = text.index(end_marker) + len(end_marker)
    return text[:s] + replacement + text[e:]


def inject_file(path: Path, old: str, new: str) -> None:
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}:{old[:40]}"))


def build_retain_source(mode: str) -> str:
    body = R41_RETAIN.read_text()
    if mode != "guarded_plain":
        body = replace_once(body, "/* PAUSE */", PAUSE_BODY, "PAUSE")

    # Apply Round 42 guarded permission restoration (`evaluation/round42_review/permissions.py`)
    # to every mode except the unguarded Round 41 negative control.
    if mode != "unguarded_probe":
        body = replace_once(
            body,
            "    let install = (||",
            "    let mut sealed_by_us = false;\n    let install = (||",
            "sealed_by_us decl",
        )
        if mode != "guarded_unsealed":
            body = replace_once(
                body,
                "        require(moved.metadata()?.mode()",
                "        sealed_by_us = true;\n        require(moved.metadata()?.mode()",
                "sealed_by_us set",
            )

        if mode == "guarded_timing":
            rollback_block = """                // Round 42 guarded permission restoration with unpaused timing instrumentation.
                if sealed_by_us {
                    let t_after_rename = std::time::Instant::now();
                    let moved = moved_opt.ok_or(io::ErrorKind::NotFound)?;
                    let t_before_check = std::time::Instant::now();
                    let current = moved.metadata()?;
                    require(inode_identity(&current) == inode_identity(&stamp))?;
                    require(current.mode() & 0o7777 == SEALED_MODE)?;
                    let t_after_check = std::time::Instant::now();
                    rx::fchmod(&original, Mode::from_bits_truncate(permissions))?;
                    let t_after_fchmod = std::time::Instant::now();
                    original.sync_all()?;
                    let t_after_sync = std::time::Instant::now();
                    if let Some(log_path) = std::env::var_os("ROLLBACK_TIMING_LOG") {
                        let sample = serde_json::json!({
                            "live_0400_window_ns": t_after_fchmod.duration_since(t_after_rename).as_nanos() as u64,
                            "check_to_change_ns": t_after_fchmod.duration_since(t_before_check).as_nanos() as u64,
                            "post_check_to_fchmod_ns": t_after_fchmod.duration_since(t_after_check).as_nanos() as u64,
                            "fchmod_sync_ns": t_after_sync.duration_since(t_after_fchmod).as_nanos() as u64,
                            "original_mode": permissions,
                        });
                        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log_path) {
                            let _ = writeln!(f, "{sample}");
                        }
                    }
                }"""
        elif mode == "no_mode_recheck_probe":
            rollback_block = """                // Negative control: sealed_by_us present, but current.mode() == SEALED_MODE check disabled.
                if sealed_by_us {
                    boundary("rollback_pre_check");
                    let moved = moved_opt.ok_or(io::ErrorKind::NotFound)?;
                    let current = moved.metadata()?;
                    require(inode_identity(&current) == inode_identity(&stamp))?;
                    // negative control: mode recheck disabled
                    boundary("rollback_toctou");
                    rx::fchmod(&original, Mode::from_bits_truncate(permissions))?;
                    original.sync_all()?;
                }"""
        else:
            rollback_block = """                // A competing save or chmod can invalidate the initial mode.
                // Only undo our own seal, on the pinned original file.
                if sealed_by_us {
                    boundary("rollback_pre_check");
                    let moved = moved_opt.ok_or(io::ErrorKind::NotFound)?;
                    let current = moved.metadata()?;
                    require(inode_identity(&current) == inode_identity(&stamp))?;
                    require(current.mode() & 0o7777 == SEALED_MODE)?;
                    boundary("rollback_toctou");
                    rx::fchmod(&original, Mode::from_bits_truncate(permissions))?;
                    original.sync_all()?;
                }"""

        body = replace_once(
            body,
            """                if let Some(moved) = moved_opt {
                    rx::fchmod(&moved, Mode::from_bits_truncate(permissions))?;
                }""",
            rollback_block,
            "guarded rollback restoration",
        )

    # Apply Round 41 negative-control toggles when requested on top of the guarded backend.
    if mode == "guarded_unsealed":
        body = replace_region(
            body,
            "/* SEAL_INODE_START */",
            "/* SEAL_INODE_END */",
            "// negative control: 0400 inode sealing disabled",
        )
        body = replace_region(
            body,
            "/* AUDIT_SEAL_START */",
            "/* AUDIT_SEAL_END */",
            "// negative control: seal audit disabled",
        )
    elif mode == "guarded_unbounded":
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
    elif mode == "guarded_leaky":
        body = replace_region(
            body,
            "/* PRIVACY_FLAG_START */",
            "/* PRIVACY_FLAG_END */",
            "const ENFORCE_PRIVACY: bool = false;",
        )

    return body


def instrument(mode: str, src: Path) -> None:
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported mode: {mode}")

    # 1. Add lab_op module to disposable cc-core only.
    (src / "cc-core/src/lab_op.rs").write_text(LAB_OP_RS)
    core_lib = src / "cc-core/src/lib.rs"
    core_lib.write_text(core_lib.read_text() + "\npub mod lab_op;\n")

    # 2. Thread observed_task_id from main.rs into server.rs and wrap block_in_place dispatch.
    inject_file(
        src / "cc-cli/src/main.rs",
        "    let observer = if let Some(id) = args.observe_task {",
        "    let observed_task_id = args.observe_task.clone();\n    let observer = if let Some(id) = args.observe_task {",
    )
    inject_file(
        src / "cc-cli/src/main.rs",
        "            server.observer = observer;",
        "            server.observer = observer;\n            server.observed_task_id = observed_task_id;",
    )
    server = src / "cc-cli/src/server.rs"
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
                let _lab_op = cc_core::lab_op::enter(
                    call.observed_task_id
                        .clone()
                        .zip(observed.as_ref().map(|(_, id)| id.clone())),
                );
                tokio::runtime::Handle::current()
                    .block_on(call.dispatch_tool(&client_id, &name, args))
            })""",
    )

    # 3. Install retain.rs into disposable cc-tools and cc-storage.
    retain_body = build_retain_source(mode)
    lock = src.parent / "Cargo.lock"
    for pkg in ("cc-tools", "cc-storage"):
        package = src / pkg
        inject_file(
            package / "Cargo.toml",
            "[dependencies]",
            '[dependencies]\nrustix = { version = "1", features = ["fs", "process"] }',
        )
        text = lock.read_text()
        index = text.index(' "serde",', text.index(f'name = "{pkg}"'))
        lock.write_text(text[:index] + ' "rustix",\n' + text[index:])
        lib = package / "src/lib.rs"
        lib.write_text(lib.read_text() + "\nmod retain;\n")
        (package / "src/retain.rs").write_text(retain_body)

    # 4. Route the 6 ordinary mutation sites through retain::change in disposable crates only.
    editor = src / "cc-tools/src/editor.rs"
    for site, replacement in [
        (
            "fs::write(target_path, content)",
            'crate::retain::change(workspace_root, target_path, before.as_deref().map(str::as_bytes), Some(content.as_bytes()), "write")',
        ),
        (
            "fs::write(target_path, new_text)",
            'crate::retain::change(workspace_root, target_path, Some(original_text.as_bytes()), Some(new_text.as_bytes()), "replace")',
        ),
        (
            "fs::write(&entry.path, &previous_content)",
            'crate::retain::change(workspace_root, &entry.path, before.as_deref().map(str::as_bytes), Some(previous_content.as_bytes()), "undo")',
        ),
        (
            "fs::remove_file(&entry.path)",
            'crate::retain::change(workspace_root, &entry.path, before.as_deref().map(str::as_bytes), None, "delete")',
        ),
    ]:
        inject_file(editor, site, replacement)

    storage = src / "cc-storage/src/checkpoint.rs"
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
                crate::retain::change(&self.workspace_root, &full_path, observed.as_deref(), Some(&data.stdout), "restart")?;""",
    )
    inject_file(
        storage,
        "            fs::remove_file(&full_path)?;\n            removed = true;",
        '            crate::retain::change(&self.workspace_root, &full_path, observed.as_deref(), None, "remove")?;\n            removed = true;',
    )


def compile_copy(mode: str, output: Path) -> str:
    with tempfile.TemporaryDirectory(prefix=f"r42-perm-{mode}-", dir="/var/tmp") as temp:
        work = Path(temp)
        for f in ("Cargo.toml", "Cargo.lock"):
            shutil.copy2(RUST_ROOT / f, work / f)
        shutil.copytree(RUST_ROOT / "crates", work / "crates")
        instrument(mode, work / "crates")
        target = work / "target/debug"
        target.mkdir(parents=True)
        for folder in ("deps", "build", ".fingerprint"):
            subprocess.run(
                ["cp", "-a", "--reflink=auto", str(RUST_ROOT / "target/debug" / folder), str(target / folder)],
                check=True,
            )
        for rs in (work / "crates").glob("*/src/**/*.rs"):
            rs.touch()
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(work / "target")
        env["CC"] = "/usr/bin/gcc"
        env["CXX"] = "/usr/bin/g++"
        env["TMPDIR"] = "/var/tmp"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        subprocess.run(
            ["cargo", "build", "--locked", "--offline", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target / "code-companion", output)
        return hashlib.sha256(output.read_bytes()).hexdigest()


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in VALID_MODES:
        raise SystemExit(f"Usage: {sys.argv[0]} <{'|'.join(VALID_MODES)}> <output_binary>")
    mode = sys.argv[1]
    out = Path(sys.argv[2]).resolve()
    digest = compile_copy(mode, out)
    print(json.dumps({"mode": mode, "output": str(out), "sha256": digest}, indent=2))


if __name__ == "__main__":
    main()
