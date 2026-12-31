"""Create an offline test initramfs from a fixed runtime and explicit lab inputs only."""

from pathlib import Path
import hashlib
import shutil
import sys
import subprocess
import re
import os

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GUEST = Path(sys.argv[1]).resolve()
GUEST.mkdir(mode=0o755)
for folder in ("dev", "tmp", "proc", "run", "sys", "etc"):
    (GUEST / folder).mkdir()
(GUEST / "tmp").chmod(0o1777)
(GUEST / "etc/passwd").write_text(
    "".join(
        f"{name}:x:{uid}:{uid}:lab:/tmp:/bin/sh\n"
        for uid, name in enumerate(("root", "broker", "reviewer", "worker"))
    )
)
(GUEST / "etc/group").write_text(
    "".join(
        f"{name}:x:{uid}:\n"
        for uid, name in enumerate(("root", "broker", "reviewer", "worker"))
    )
)
(GUEST / "etc/workers").write_text(str(int(sys.argv[2])))
libraries = set()


def put(path, dest, dynamic=False):
    target = GUEST / dest
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, target)
    target.chmod(0o755 if os.access(path, os.X_OK) else 0o644)
    if dynamic:
        output = subprocess.check_output(["ldd", str(path)], text=True)
        if "not found" in output:
            raise RuntimeError("missing library")
        libraries.update(re.findall(r"(/[^ \t\n]+) \(0x", output))


put(sys.executable, "bin/python3", True)
put("/bin/sh", "bin/sh", True)
stdlib = Path(sys.base_prefix) / "lib/python3.12"
for file in stdlib.rglob("*"):
    rel = file.relative_to(stdlib)
    if rel.parts[0] in ("site-packages", "test", "idlelib", "ensurepip", "tkinter"):
        continue
    if file.is_file() and file.suffix in (".py", ".so"):
        put(file, Path("lib/python3.12") / rel, file.suffix == ".so")
packages = Path(sys.prefix) / "lib/python3.12/site-packages"
for name in (
    "OpenSSL",
    "cryptography",
    "cbor2",
    "pyasn1",
    "cffi",
    "typing_extensions.py",
):
    folder = packages / name
    for file in [folder] if folder.is_file() else folder.rglob("*"):
        if file.is_file() and file.suffix in (".py", ".so"):
            put(
                file,
                Path("lib/python3.12/site-packages") / file.relative_to(packages),
                file.suffix == ".so",
            )
for file in packages.glob("_cffi_backend*.so"):
    put(file, Path("lib/python3.12/site-packages") / file.name, True)

release = "code-companion-rs/target/release/code-companion"
put(ROOT / release, release, True)
for lib in sorted(libraries):
    put(lib, lib.lstrip("/"))
for line in (
    (ROOT / "evaluation/owner_confirmation/evidence/inputs.sha256")
    .read_text()
    .splitlines()
):
    expected, file = line.split()
    if hashlib.sha256((ROOT / file).read_bytes()).hexdigest() != expected:
        raise RuntimeError("changed Round 43 dependency")
    if file.endswith(".py"):
        put(ROOT / file, file)
for name in (
    "stage0/limits.json",
    "stage0/development.json",
    "owner_confirmation/experiment.py",
    "protected_confirmation/verifier.py",
    "protected_confirmation/checks.py",
):
    put(ROOT / "evaluation" / name, Path("evaluation") / name)
for name in ("guest.py", "registry.py", "live_request.py"):
    put(HERE / name, name)
put(HERE / "init.py", "init")
(GUEST / "init").chmod(0o755)
