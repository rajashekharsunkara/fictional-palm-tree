"""Reproduce at the last pre-mutation boundary in an isolated build."""
from pathlib import Path
import hashlib
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "retry"))
from build_copies import lab, support


def inject(mode, src):
    if mode not in ("prior", "current"):
        raise ValueError(mode)
    editor = src / "cc-tools/src/editor.rs"
    storage = src / "cc-storage/src/checkpoint.rs"
    for point, site in (
        ("write", "if let Err(e) = fs::write(target_path, content) {"),
        ("replace", "if let Err(e) = fs::write(target_path, new_text) {"),
        ("undo", "if let Err(err) = fs::write(&entry.path, &previous_content) {"),
        ("delete", "if let Err(err) = fs::remove_file(&entry.path) {"),
    ):
        lab.pause(editor, site, point)
    lab.pause(storage, "self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;", "restart")
    lab.pause(storage, "            fs::remove_file(&full_path)?;\n            removed = true;", "remove")


if __name__ == "__main__":
    support.modify = inject
    mode, dest = sys.argv[1], Path(sys.argv[2]).resolve()
    if mode == "prior":
        root = lab.ROOT
        prior = root / "target/round34"
        manifest = Path(__file__).resolve().parents[1] / "retry/evidence/sources.sha256"
        for line in manifest.read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            saved = prior / Path(name).relative_to(root.name)
            if hashlib.sha256(saved.read_bytes()).hexdigest() != digest:
                raise AssertionError(f"Wrong Round 34 source: {name}")
        with tempfile.TemporaryDirectory(dir=root / "target") as tmp:
            lab.ROOT = Path(tmp)
            for name in ("Cargo.toml", "Cargo.lock", "crates"):
                (lab.ROOT / name).symlink_to(prior / name)
            (lab.ROOT / "target").mkdir()
            (lab.ROOT / "target/debug").symlink_to(root / "target/debug")
            support.compile_copy(mode, dest)
    else:
        support.compile_copy(mode, dest)
