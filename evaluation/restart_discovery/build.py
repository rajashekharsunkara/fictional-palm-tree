"""Compile standalone Round 38 laboratory binaries into disposable target copies."""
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

REPLY_PAUSE = r'''
        if let Some(base) = std::env::var_os("TRIAL_PROBE") {
            let dir = std::path::Path::new(&base);
            if std::fs::read_to_string(dir.join("armed")).is_ok_and(|s| s == "reply") {
                std::fs::write(dir.join("entered"), "reply").unwrap();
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
        body = replace_once(
            body,
            'let home_store = base.join("retained");',
            """let store_base = std::env::var_os("LAB_OTHER_FS").map(PathBuf::from)
        .unwrap_or_else(|| base.to_owned());
    let _private = private_directory(&store_base)?;
    let home_store = store_base.join("retained");""",
            "LAB_OTHER_FS",
        )
        for point in ("detached", "installed", "marker", "dirsync"):
            marker = f'boundary("{point}");'
            enospc = (
                f'{marker}\n'
                f'        if std::env::var("LAB_ENOSPC").as_deref() == Ok("{point}")\n'
                f'            && std::env::var("LAB_ROUTE").map_or(true, |r| r == route)\n'
                f'        {{\n'
                f'            return Err(io::Error::from_raw_os_error(libc::ENOSPC));\n'
                f'        }}'
            )
            body = replace_once(body, marker, enospc, f"enospc:{point}")

    if mode == "marker-trust":
        # Negative control: trust a visible done marker alone without checking
        # durable task/ledger/journal settlement.
        body = replace_region(
            body,
            "/* SETTLEMENT_LOAD_START */",
            "/* SETTLEMENT_LOAD_END */",
            "// negative control: ledger/journal load disabled",
        )
        body = replace_region(
            body,
            "/* SETTLEMENT_CHECK_START */",
            "/* SETTLEMENT_CHECK_END */",
            "// negative control: settlement cross-check disabled",
        )
        body = replace_region(
            body,
            "/* SETTLEMENT_REVERSE_START */",
            "/* SETTLEMENT_REVERSE_END */",
            "// negative control: reverse settlement check disabled",
        )
    elif mode == "unbound":
        # Negative control: skip pre-mutation durable operation binding and fall
        # back to sequential slot numbers (0, 1, ...) without operation IDs.
        body = replace_region(
            body,
            "/* PRE_MUTATION_BINDING_START */",
            "/* PRE_MUTATION_BINDING_END */",
            'let task_id = String::new();\n    let op_id = format!("{}", fs::read_dir(base.join("retained")).map(|d| d.count()).unwrap_or(0));',
        )
        body = replace_region(
            body,
            "/* ARCHIVE_AUDIT_START */",
            "/* ARCHIVE_AUDIT_END */",
            "// negative control: unbound archive without operation ID audit",
        )
    elif mode == "disabled":
        # Negative control: skip PublishedChange proof on finalization failure and
        # allow new.txt creation ahead of checking incomplete archive entries.
        audit_start = body.index("/* ARCHIVE_AUDIT_START */")
        audit_end = body.index("/* ARCHIVE_AUDIT_END */") + len("/* ARCHIVE_AUDIT_END */")
        audit_block = body[audit_start:audit_end]
        body = body[:audit_start] + body[audit_end:]
        create_end = "    let original = open(&work, name, OFlags::RDWR, 0)?;"
        body = replace_once(
            body,
            create_end,
            audit_block + "\n" + create_end,
            "disabled:move-audit",
        )
        body = replace_region(
            body,
            "/* PUBLISHED_PROOF_START */",
            "/* PUBLISHED_PROOF_END */",
            "finalize",
        )
    elif mode == "rollback-fault":
        # Negative control: overwrite a competing arrival during rollback.
        body = replace_once(
            body,
            'rx::renameat_with(&slot, "old", &work, name, RenameFlags::NOREPLACE)?;',
            'rx::renameat_with(&slot, "old", &work, name, RenameFlags::empty())?;',
            "rollback-fault",
        )
    return body


def instrument(mode, src):
    valid = {"plain", "probe", "marker-trust", "unbound", "disabled", "rollback-fault"}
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
    if mode != "plain":
        inject_file(server, "        let result = if is_error {", REPLY_PAUSE + "        let result = if is_error {")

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

    # 4. Route the 6 synthetic mutation sites through retain::change in temporary crates only.
    editor = src / "cc-tools/src/editor.rs"
    for site, replacement in [
        (
            "fs::write(target_path, content)",
            'crate::retain::change(workspace_root,target_path,before.as_deref().map(str::as_bytes),Some(content.as_bytes()),"write")',
        ),
        (
            "fs::write(target_path, new_text)",
            'crate::retain::change(workspace_root,target_path,Some(original_text.as_bytes()),Some(new_text.as_bytes()),"replace")',
        ),
        (
            "fs::write(&entry.path, &previous_content)",
            'crate::retain::change(workspace_root,&entry.path,before.as_deref().map(str::as_bytes),Some(previous_content.as_bytes()),"undo")',
        ),
        (
            "fs::remove_file(&entry.path)",
            'crate::retain::change(workspace_root,&entry.path,before.as_deref().map(str::as_bytes),None,"delete")',
        ),
    ]:
        inject_file(editor, site, replacement)

    storage = src / "cc-storage/src/checkpoint.rs"
    inject_file(
        storage,
        "let validate = || {",
        "let observed = fs::read(&full_path)?;\n        let validate = || {",
    )
    inject_file(
        storage,
        "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
        """let blob = format!("{commit_id}:{normalized}");
                let data = self.run_git_checked(&tmp_index, ["cat-file","blob",&blob])?;
                crate::retain::change(&self.workspace_root,&full_path,Some(&observed),Some(&data.stdout),"restart")?;""",
    )
    inject_file(
        storage,
        "            fs::remove_file(&full_path)?;\n            removed = true;",
        '            crate::retain::change(&self.workspace_root,&full_path,Some(&observed),None,"remove")?;\n            removed = true;',
    )


def compile_copy(mode, output):
    with tempfile.TemporaryDirectory(prefix="r38-lab-", dir=ROOT / "target") as temp:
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
