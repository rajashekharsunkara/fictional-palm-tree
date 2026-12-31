"""Extend the Round 36 synthetic backend only inside a temporary crate copy."""
import importlib.util
from pathlib import Path
import sys

previous = Path(__file__).resolve().parents[1] / "workspace_recovery/build.py"
spec = importlib.util.spec_from_file_location("retention", previous)
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)


def instrument(mode, src):
    if mode not in {"plain", "probe", "disabled", "rollback-fault"}:
        raise ValueError(mode)
    prior.instrument("plain" if mode == "plain" else "probe", src)
    for crate in ("cc-tools", "cc-storage"):
        path = src / crate / "src/retain.rs"
        text = path.read_text()

        def change(old, new):
            nonlocal text
            if text.count(old) != 1:
                raise ValueError(old)
            text = text.replace(old, new)

        # A missing file can be an interrupted removal. Check prior slots first.
        end = "    let permissions = stamp.mode() & 0o7777;"
        block = text[text.index("    let Some(expected)"):text.index(end) + len(end)]
        if mode != "disabled":
            change(block, "")
            change("sm.dev() == stamp.dev()", "sm.dev() == work.metadata()?.dev()")
            change("    let id = count.to_string();", block + "\n    let id = count.to_string();")
        if mode != "plain":
            for point in ("installed", "detached"):
                cond = f'std::env::var("LAB_ENOSPC").as_deref() == Ok("{point}")'
                change(cond, cond + ' && std::env::var("LAB_ROUTE").map_or(true, |r| r == route)')
            change("// A competing creation wins.", 'boundary("rollback"); // A competing creation wins.')
        if mode != "disabled":
            change("    let record = serde_json::json!", """    let before_sha256 = digest(expected)?;
    let after_sha256 = after.map(digest).transpose()?;
    let record = serde_json::json!""")
            change('"before":digest(expected)?', '"before":before_sha256')
            change('"proposal":after.map(digest).transpose()?', '"proposal":after_sha256')
            change('    boundary("installed");', '    (|| -> io::Result<()> {\n    boundary("installed");')
            change("    slot.sync_all()\n}", """    slot.sync_all()
    })().map_err(|err| io::Error::other(cc_core::error::PublishedChange {
        before_sha256, after_sha256, reason: err.to_string(),
    }))
}""")
        if mode == "rollback-fault":
            # Disposable two-file fixture only. Simulate overwriting a new arrival.
            change('rx::renameat_with(&slot, "old", &work, name, RenameFlags::NOREPLACE)?;',
                   'rx::renameat_with(&slot, "old", &work, name, RenameFlags::empty())?;')
        path.write_text(text)


if __name__ == "__main__":
    prior.support.modify = instrument
    prior.support.compile_copy(sys.argv[1], Path(sys.argv[2]).resolve())
