"""Compile standalone Round 41 bounded-retention and negative-control binaries.

Modes:
- plain: full Round 41 protections, no TRIAL_PROBE timing pause.
- probe: full Round 41 protections with TRIAL_PROBE timing pause.
- unsealed: negative control with 0400 inode sealing and seal audit disabled.
- unbounded: negative control with open-writer probe, per-file quota, and total archive byte quota disabled.
- leaky: negative control with excluded-path, nested-git, and content-secret privacy checks disabled.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "code-companion-rs"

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
        if dir.join("armed").exists()
            && std::fs::read_to_string(dir.join("armed")).is_ok_and(|s| {
                s == _name
                    || (s.is_empty()
                        && !matches!(
                            _name,
                            "detached" | "installed" | "publish" | "rollback" | "marker" | "dirsync"
                        ))
            })
        {
            std::fs::write(dir.join("entered"), _name).unwrap();
            let start = std::time::Instant::now();
            while !dir.join("resume").exists() {
                assert!(start.elapsed().as_secs() < 10, "probe was not released");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
'''


def replace_once(text, old, new, label=""):
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old!r}, found {count}")
    return text.replace(old, new)


def replace_region(text, start_marker, end_marker, replacement):
    s = text.index(start_marker)
    e = text.index(end_marker) + len(end_marker)
    return text[:s] + replacement + text[e:]


def inject_file(path, old, new):
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}:{old[:40]}"))


def build_retain_source(mode):
    body = (HERE / "retain.rs").read_text()
    if mode != "plain":
        body = replace_once(body, "/* PAUSE */", PAUSE_BODY, "PAUSE")

    if mode == "unsealed":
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
    elif mode == "unbounded":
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
    elif mode == "leaky":
        body = replace_region(
            body,
            "/* PRIVACY_FLAG_START */",
            "/* PRIVACY_FLAG_END */",
            "const ENFORCE_PRIVACY: bool = false;",
        )
    return body


def instrument(mode, src):
    valid = {"plain", "probe", "unsealed", "unbounded", "leaky"}
    if mode not in valid:
        raise ValueError(f"Unsupported mode: {mode}")

    # 1. Add lab_op module to temporary cc-core only.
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

    # 3. Install standalone retain.rs into temporary cc-tools and cc-storage.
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

    # 4. Route the 6 ordinary mutation sites through retain::change in temporary crates only.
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


def compile_copy(mode, output):
    with tempfile.TemporaryDirectory(prefix="r41-lab-", dir=ROOT / "target") as temp:
        work = Path(temp)
        for f in ("Cargo.toml", "Cargo.lock"):
            shutil.copy2(ROOT / f, work / f)
        shutil.copytree(ROOT / "crates", work / "crates")
        instrument(mode, work / "crates")
        target = work / "target/debug"
        target.mkdir(parents=True)
        for folder in ("deps", "build", ".fingerprint"):
            subprocess.run(
                ["cp", "-a", "--reflink=always", ROOT / "target/debug" / folder, target / folder],
                check=True,
            )
        for rs in (work / "crates").glob("*/src/**/*.rs"):
            rs.touch()
        env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
        env.setdefault("CC", "/usr/bin/gcc")
        env.setdefault("CXX", "/usr/bin/g++")
        subprocess.run(
            ["cargo", "build", "--locked", "--offline", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        shutil.copy2(target / "code-companion", output)


if __name__ == "__main__":
    compile_copy(sys.argv[1], Path(sys.argv[2]).resolve())
