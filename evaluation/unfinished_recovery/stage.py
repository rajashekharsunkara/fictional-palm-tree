"""Stage a fresh comparison copy, with the unmodified Round 49 regression."""

from pathlib import Path
import sys
import shutil
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "capture_gaps"))
from build import prepare_disposable_workspace, REPO, RUST_ROOT  # noqa: E402

lab = Path(tempfile.mkdtemp(prefix="cc-recovery51-", dir="/var/tmp"))
work = lab / "code-companion-rs"
work.mkdir()
prepare_disposable_workspace("candidate", work)
for root, dest, items in [
    (RUST_ROOT, work, ["action.yml", "README.md", "scripts", ".github"]),
    (REPO, lab, ["action.yml", ".github"]),
]:
    for item in items:
        src = root / item
        if src.is_dir():
            shutil.copytree(src, dest / item)
        elif src.is_file():
            shutil.copy2(src, dest / item)
examples = work / "crates/cc-storage/examples"
examples.mkdir(exist_ok=True)
shutil.copy2(here.parent / "reviewer_preview/rollover.rs", examples)
for src in ["cc-storage/src/operations.rs", "cc-cli/src/server.rs"]:
    shutil.copy2(work / "crates" / src, lab)
print(lab)
