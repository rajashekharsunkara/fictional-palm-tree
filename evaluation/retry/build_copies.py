"""Build only disposable copies. Keep the pauses and defects out of the product."""
import hashlib
from pathlib import Path
import tempfile
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cancellation"))
import probes as support
from probes import lab


def instrument(mode, src):
    server = src / "cc-cli/src/server.rs"
    lab.pause(server, "let result = if is_error {", "recorded")
    if mode == "faulty":
        history = src / "cc-cli/src/trial/history.rs"
        lab.inject(history, "let refusal = self.reserve(root, &task, &mut operation, supplied);",
                   """let _ = self.reserve(root, &task, &mut operation, supplied);
                      operation.reference = None;
                      let refusal = None;""")
        lab.inject(history, "verified_key(root, &task, Some(&current_hash(root, &self.name)?))",
                   "next_key(&task)")
        lab.inject(server, "else if supplied.is_some()", "else if false && supplied.is_some()")
        lab.inject(src / "cc-cli/src/task/linux.rs", 'item["repeat_intent"] = "unknown".into();',
                   'item["repeat_intent"] = "retry".into();')
    elif mode not in ("reply", "prior"):
        raise ValueError(mode)


if __name__ == "__main__":
    support.modify = instrument
    mode, dest = sys.argv[1], Path(sys.argv[2]).resolve()
    if mode == "prior":
        root = lab.ROOT
        prior = root / "target/round33"
        manifest = support.HERE / "evidence/sources.sha256"
        for line in manifest.read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            saved = prior / Path(name).relative_to(root.name)
            if hashlib.sha256(saved.read_bytes()).hexdigest() != digest:
                raise AssertionError(f"Wrong Round 33 source: {name}")
        with tempfile.TemporaryDirectory(dir=root / "target") as tmp:
            lab.ROOT = Path(tmp)
            for name in ("Cargo.toml", "Cargo.lock", "crates"):
                (lab.ROOT / name).symlink_to(prior / name)
            (lab.ROOT / "target").mkdir()
            (lab.ROOT / "target/debug").symlink_to(root / "target/debug")
            support.compile_copy(mode, dest)
    else:
        support.compile_copy(mode, dest)
