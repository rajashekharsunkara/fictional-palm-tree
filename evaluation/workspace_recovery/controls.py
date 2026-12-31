"""Verify the expected negative controls, including a temporary faulty offline extractor."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import recover
from checks import exercise, substitution

folder = Path(sys.argv[1]).resolve()
here = Path(__file__).resolve().parent
run = subprocess.run([sys.executable, "-B", here / "checks.py"], capture_output=True, text=True,
                     env=dict(os.environ, STAGE1_BIN=str(folder / "fault")))
(folder / "fault-checks.json").write_text(run.stdout)
if run.returncode != 1 or "failed checks" not in run.stderr:
    raise AssertionError(run.stderr[-800:])
checks = json.loads(run.stdout)
missed = [row for row in checks["passed"] if "substitution" not in row]
if len(checks["failed"]) != 21 or missed:
    raise AssertionError(missed)
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    # New process, test fixture only. Remove the identity/size/no-replace guards
    # independently from the disposable server controls above.
    text = (here / "rescue.py").read_text()
    for old, new in [
            ("LIMIT = 1024 * 1024", "LIMIT = 2 * 1024 * 1024"),
            ('check(meta["identity"] == [old.st_dev, old.st_ino, old.st_uid, old.st_gid, old.st_mode])',
             'check(old.st_uid == os.geteuid())'),
            ("os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW", "os.O_RDONLY | os.O_NONBLOCK"),
            ("os.link(temporary, output, src_dir_fd=dest, dst_dir_fd=dest, follow_symlinks=False)",
             "os.replace(temporary, output, src_dir_fd=dest, dst_dir_fd=dest)"),
            ("os.unlink(temporary, dir_fd=dest)", "os.fsync(dest)")]:
        if text.count(old) != 1:
            raise AssertionError(old)
        text = text.replace(old, new)
    (root / "rescue.py").write_text(text)
    recover.HERE = root
    failed = []
    for case in ("identity", "symlink", "destination", "grow"):
        try:
            exercise(substitution, case)
        except AssertionError as err:
            if str(err) != "0 != 1":
                raise
            failed.append(case)
    if len(failed) != 4:
        raise AssertionError(failed)
    print(json.dumps(dict(server_assertions=len(checks["failed"]), extractor_unexpected_successes=failed,
                          checks_detecting_faults=25), indent=2))
