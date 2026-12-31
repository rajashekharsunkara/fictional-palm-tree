"""Inject the lab backend into temporary Cargo sources only."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cancellation"))
import probes as support
from probes import lab

HERE = Path(__file__).resolve().parent


def instrument(mode, src):
    if mode not in {"plain", "probe", "fault"}:
        raise ValueError(mode)
    body = (HERE / "retain.rs").read_text()
    if mode in {"probe","fault"}:
        pause = lab.PAUSE.replace('"SITE"', '_name').replace(
            'if dir.join("armed").exists() {',
            '''if dir.join("armed").exists() && (std::fs::read_to_string(dir.join("armed"))
                .is_ok_and(|s| s == _name || (s.is_empty() && !matches!(_name,"detached"|"installed"|"publish")))) {''')
        body = body.replace("/* PAUSE */", pause)
        # Only timing builds accept alternate storage and injected ENOSPC.
        body = body.replace('let home_store = base.join("retained");', """
            let store_base = std::env::var_os("LAB_OTHER_FS").map(std::path::PathBuf::from)
                .unwrap_or_else(|| base.to_owned());
            let private = directory(&store_base)?;
            require(private.metadata()?.mode() & 0o077 == 0)?;
            let home_store = store_base.join("retained");""")
        for point in ["detached", "installed"]:
            marker = f'boundary("{point}");'
            body = body.replace(marker, marker + f"""
                if std::env::var("LAB_ENOSPC").as_deref() == Ok("{point}") {{
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }}""")
    if mode == "fault":
        # Negative controls only. Operate on the two allowlisted fake files.
        def change(old, new):
            nonlocal body
            if body.count(old) != 1:
                raise ValueError(old)
            body = body.replace(old, new)

        # An unsafe fallback for a refused admission, only in these fixtures.
        change("let original = open(&work", """
            if base.join("fallback").exists() {
                let bytes = after.ok_or(io::ErrorKind::InvalidData)?;
                prepare(&work,"lab-fallback",bytes,0o600)?;
                return Ok(rx::renameat_with(&work, "lab-fallback", &work, name, RenameFlags::empty())?);
            }
            let original = open(&work""")
        change('let permissions = stamp.mode() & 0o7777;', 'let permissions = if base.join("force-mode").exists() { 0o666 } else { stamp.mode() & 0o7777 };')
        change('boundary("detached");', """
            if base.join("interrupt").exists() {
                rx::unlinkat(&slot, "old", rx::AtFlags::empty())?;
                prepare(&slot,"old",expected,permissions)?;
            }
            boundary("detached");""")
        change('identity(&moved.metadata()?) == identity(&stamp) && snapshot(&moved)? == expected',
               'true')
        change('rx::renameat_with(&slot, "new", &work, name, RenameFlags::NOREPLACE)?;',
               'rx::renameat_with(&slot, "new", &work, name, RenameFlags::empty())?;')
        change('boundary("installed");', '''boundary("installed");
            // Keep a byte copy but sever the original handle, updating the lab receipt.
            rx::unlinkat(&slot, "old", rx::AtFlags::empty())?;
            let copy = prepare(&slot,"old",expected,permissions)?;
            let mut receipt = record;
            receipt["identity"] = serde_json::json!(identity(&copy.metadata()?));
            rx::unlinkat(&slot,"info",rx::AtFlags::empty())?;
            prepare(&slot,"info",&serde_json::to_vec(&receipt)?,0o600)?;''')
    lock = src.parent / "Cargo.lock"
    for name in ("cc-tools", "cc-storage"):
        package = src / name
        lab.inject(package / "Cargo.toml", "[dependencies]",
                   '[dependencies]\nrustix = { version = "1", features = ["fs", "process"] }')
        text = lock.read_text()
        index = text.index(' "serde",', text.index(f'name = "{name}"'))
        lock.write_text(text[:index] + ' "rustix",\n' + text[index:])
        lib = package / "src/lib.rs"
        lib.write_text(lib.read_text() + "\nmod retain;\n")
        (package / "src/retain.rs").write_text(body)
    editor = src / "cc-tools/src/editor.rs"
    for site, replacement in [
        ("fs::write(target_path, content)",
         'crate::retain::change(workspace_root,target_path,before.as_deref().map(str::as_bytes),Some(content.as_bytes()),"write")'),
        ("fs::write(target_path, new_text)",
         'crate::retain::change(workspace_root,target_path,Some(original_text.as_bytes()),Some(new_text.as_bytes()),"replace")'),
        ("fs::write(&entry.path, &previous_content)",
         'crate::retain::change(workspace_root,&entry.path,before.as_deref().map(str::as_bytes),Some(previous_content.as_bytes()),"undo")'),
        ("fs::remove_file(&entry.path)",
         'crate::retain::change(workspace_root,&entry.path,before.as_deref().map(str::as_bytes),None,"delete")')]:
        lab.inject(editor, site, replacement)
    storage = src / "cc-storage/src/checkpoint.rs"
    lab.inject(storage, 'let validate = || {', '''let observed = fs::read(&full_path)?;
        let validate = || {''')
    lab.inject(storage, "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;",
               '''let blob = format!("{commit_id}:{normalized}");
                let data = self.run_git_checked(&tmp_index, ["cat-file","blob",&blob])?;
                crate::retain::change(&self.workspace_root,&full_path,Some(&observed),Some(&data.stdout),"restart")?;''')
    lab.inject(storage, '            fs::remove_file(&full_path)?;\n            removed = true;',
               '''            crate::retain::change(&self.workspace_root,&full_path,Some(&observed),None,"remove")?;
            removed = true;''')


if __name__ == "__main__":
    support.modify = instrument
    support.compile_copy(sys.argv[1], Path(sys.argv[2]).resolve())
