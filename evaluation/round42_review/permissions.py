"""Rebuild the Round 41 lab with guarded permission restoration in temporary copies only."""
import importlib.util
from pathlib import Path
import sys

source = Path(__file__).resolve().parents[1] / "bounded_retention/build.py"
spec = importlib.util.spec_from_file_location("round41", source)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
prior = lab.build_retain_source


def guarded(mode):
    body = prior(mode)
    body = lab.replace_once(body, "    let install = (||", """    let mut sealed_by_us = false;
    let install = (||""")
    body = lab.replace_once(body, "        require(moved.metadata()?.mode()", """        sealed_by_us = true;
        require(moved.metadata()?.mode()""")
    body = lab.replace_once(body, """                if let Some(moved) = moved_opt {
                    rx::fchmod(&moved, Mode::from_bits_truncate(permissions))?;
                }""", """                // A competing save or chmod can invalidate the initial mode.
                // Only undo our own seal, on the pinned original file.
                if sealed_by_us {
                    let moved = moved_opt.ok_or(io::ErrorKind::NotFound)?;
                    let current = moved.metadata()?;
                    require(inode_identity(&current) == inode_identity(&stamp))?;
                    require(current.mode() & 0o7777 == SEALED_MODE)?;
                    rx::fchmod(&original, Mode::from_bits_truncate(permissions))?;
                    original.sync_all()?;
                }""")
    return body


if __name__ == "__main__":
    lab.build_retain_source = guarded
    lab.compile_copy("probe", Path(sys.argv[1]).resolve())
