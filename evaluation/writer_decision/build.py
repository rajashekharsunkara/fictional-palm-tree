"""Compile disposable Round 40 product-candidate and negative-control binaries.

Modes:
- candidate: general-path non-retaining lease guard (guard.rs) over the 6 ordinary write/undo routes.
- self-break: takes F_RDLCK then attempts an in-place nonblocking writable open on the leased file.
- no-lease: two-move staging without F_SETLEASE acquisition.
- no-break-check: takes F_SETLEASE at acquisition, never checks F_GETLEASE afterward.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "code-companion-rs"

PAUSE_BODY = r'''
    if let Some(base) = std::env::var_os("TRIAL_PROBE") {
        let dir = std::path::Path::new(&base);
        if dir.join("armed").exists()
            && std::fs::read_to_string(dir.join("armed")).is_ok_and(|s| {
                s == _name
                    || (s.is_empty()
                        && !matches!(_name, "publish" | "installed"))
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

SELF_BREAK_BODY = r'''
    let _self_write = open_beneath(
        &parent_fd,
        Path::new(&leaf),
        OFlags::WRONLY | OFlags::TRUNC,
        0,
    )
    .map_err(|err| {
        io::Error::other(format!(
            "Self-break conflict: in-place write conflicted with own read lease ({err})"
        ))
    })?;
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


def build_guard_source(mode):
    body = (HERE / "guard.rs").read_text()
    body = replace_once(body, "/* PAUSE */", PAUSE_BODY, "PAUSE")
    if mode == "self-break":
        body = replace_once(body, "/* SELF_BREAK_HOOK */", SELF_BREAK_BODY, "SELF_BREAK_HOOK")
    elif mode == "no-lease":
        body = replace_region(
            body,
            "/* TAKE_LEASE_START */",
            "/* TAKE_LEASE_END */",
            "let _ = rel;\n        Ok(Self { file, active: false })",
        )
    elif mode == "no-break-check":
        body = replace_region(
            body,
            "/* INTACT_START */",
            "/* INTACT_END */",
            "true",
        )
    return body


def instrument(mode, src):
    valid = {"candidate", "self-break", "no-lease", "no-break-check"}
    if mode not in valid:
        raise ValueError(f"Unsupported mode: {mode}")

    guard_body = build_guard_source(mode)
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
        lib.write_text(lib.read_text() + "\nmod guard;\n")
        (package / "src/guard.rs").write_text(guard_body)

    editor = src / "cc-tools/src/editor.rs"
    for site, replacement in [
        (
            "fs::write(target_path, content)",
            'crate::guard::change(workspace_root, target_path, before.as_deref().map(str::as_bytes), Some(content.as_bytes()), "write")',
        ),
        (
            "fs::write(target_path, new_text)",
            'crate::guard::change(workspace_root, target_path, Some(original_text.as_bytes()), Some(new_text.as_bytes()), "replace")',
        ),
        (
            "fs::write(&entry.path, &previous_content)",
            'crate::guard::change(workspace_root, &entry.path, before.as_deref().map(str::as_bytes), Some(previous_content.as_bytes()), "undo")',
        ),
        (
            "fs::remove_file(&entry.path)",
            'crate::guard::change(workspace_root, &entry.path, before.as_deref().map(str::as_bytes), None, "delete")',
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
                crate::guard::change(&self.workspace_root, &full_path, observed.as_deref(), Some(&data.stdout), "restart")?;""",
    )
    inject_file(
        storage,
        "            fs::remove_file(&full_path)?;\n            removed = true;",
        '            crate::guard::change(&self.workspace_root, &full_path, observed.as_deref(), None, "remove")?;\n            removed = true;',
    )


def compile_copy(mode, output):
    with tempfile.TemporaryDirectory(prefix="r40-lab-", dir=ROOT / "target") as temp:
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
