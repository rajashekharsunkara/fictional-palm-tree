"""Compile a temporary instrumented copy. No pause, environment control or test branch in production."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2] / "code-companion-rs"
PAUSE = r'''
    if let Some(base) = std::env::var_os("TRIAL_PROBE") {
        let dir = std::path::Path::new(&base);
        if dir.join("armed").exists() {
            std::fs::write(dir.join("entered"), "SITE").unwrap();
            let start = std::time::Instant::now();
            while !dir.join("resume").exists() {
                assert!(start.elapsed().as_secs() < 10, "probe was not released");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
'''


def inject(path, old, new):
    source = path.read_text()
    if source.count(old) != 1:
        raise ValueError(f"Expected exactly one site in {path.name}: {old}")
    path.write_text(source.replace(old, new))


def pause(path, site, label):
    inject(path, site, PAUSE.replace("SITE", label) + site)


def instrument(mode, src):
    if mode == "before":
        editor = src / "cc-tools/src/editor.rs"
        pause(editor, "if let Err(e) = fs::write(target_path, content) {", "write")
        pause(editor, "if let Err(err) = fs::write(&entry.path, &previous_content) {", "undo")
        pause(src / "cc-storage/src/checkpoint.rs",
              "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;", "restart")
    elif mode in ("fixed", "overwrite", "unverified", "unobserved"):
        versions = src / "cc-cli/src/trial/linux/versions.rs"
        for label, args in (("detach", "work, name, saved, old"), ("publish", "saved, staged, work, name")):
            site = f"renameat_with({args}, RenameFlags::NOREPLACE)?;"
            inject(versions, site, f'if std::env::var("TRIAL_BOUNDARY").as_deref() == Ok("{label}") {{'
                   + PAUSE.replace("SITE", label) + "}" + site)
        if mode == "overwrite":
            inject(versions, "staged, work, name, RenameFlags::NOREPLACE", "staged, work, name, RenameFlags::empty()")
        if mode == "unverified":
            inject(versions, "        check()?;", "        // injected missing precondition")
            inject(versions, "    check()?;", "    // injected missing postcondition")
        if mode == "unobserved":
            inject(versions, "sha256_hex(&bytes) == hash,", "true,")
            inject(versions, 'remaining.is_empty(), "Missing trial version"', 'true, "Missing trial version"')
    else:
        raise ValueError(mode)


def build(mode, work, binary):
    source = ROOT / "target/round31" if mode == "before" else ROOT
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(source / f, work / f)
    shutil.copytree(source / "crates", work / "crates")
    instrument(mode, work / "crates")
    target = work / "target/debug"
    target.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(["cp", "-a", "--reflink=always", ROOT / "target/debug" / folder,
                        target / folder], check=True)
    # Rebuild local crates even when Cargo's dependency cache predates a source rollback.
    for manifest in (work / "crates").glob("*/src/*.rs"):
        manifest.touch()
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
    subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "cc-cli"], cwd=work, env=env, check=True)
    shutil.copy2(target / "code-companion", binary)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="race-lab-", dir=ROOT / "target") as temp:
        build(sys.argv[1], Path(temp), Path(sys.argv[2]))
