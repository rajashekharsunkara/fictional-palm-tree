"""Rebuild the original probe from the ignored local Round 36 backup."""
import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile

previous = Path(__file__).resolve().parents[1] / "workspace_recovery/build.py"
spec = importlib.util.spec_from_file_location("retention", previous)
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)

root = prior.lab.ROOT
saved = root / "target/round36"
manifest = Path(__file__).resolve().parents[1] / "workspace_recovery/evidence/sources.sha256"
for line in manifest.read_text().splitlines():
    digest, name = line.split(maxsplit=1)
    source = saved / Path(name).relative_to(root.name)
    if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
        raise AssertionError(f"Wrong Round 36 source {name}")
with tempfile.TemporaryDirectory(dir=root / "target") as tmp:
    prior.lab.ROOT = Path(tmp)
    for name in ("Cargo.toml", "Cargo.lock", "crates"):
        (prior.lab.ROOT / name).symlink_to(saved / name)
    (prior.lab.ROOT / "target").mkdir()
    (prior.lab.ROOT / "target/debug").symlink_to(root / "target/debug")
    prior.support.modify = prior.instrument
    prior.support.compile_copy("probe", Path(sys.argv[1]).resolve())
