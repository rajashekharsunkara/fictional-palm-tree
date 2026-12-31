"""Exercise the actual server. Every project and its external state are disposable."""

import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unfinished_recovery"))
from faults51 import w, write, barrier, kill, snapshot, connect  # noqa: E402

CASES = (
    "joint",
    "missing_local_pair",
    "external_old",
    "external_missing",
    "truncated",
    "bad_digest",
    "link",
    "alias",
    "public_file",
    "public_dir",
    "replaced_root",
    "changed_config",
    "peer_already_open",
    "in_workspace",
)


def outside(t):
    return (
        Path(t.env["CODE_COMPANION_CONFIG_DIR"])
        / "cc-heads-v1"
        / hashlib.sha256(os.fsencode(t.project.resolve())).hexdigest()
    )


def check(t, case, prior):
    w.start(t)
    if case == "in_workspace":
        t.env["CODE_COMPANION_CONFIG_DIR"] = str(t.project / "inner")
        with connect(t) as c:
            msg, err = write(c, "other.txt", "other\n")
        return dict(
            refused=err,
            diagnostic="unavailable" in msg,
            no_write=not (t.project / "other.txt").exists(),
            no_inner_record=not outside(t).exists(),
        )
    state = t.project / ".code-companion"
    journal = state / "operations.json"
    lock = state / "operations.json.lock"
    with connect(t) as c:
        t.assertFalse(write(c, "seed.txt", "seed\n")[1])
    head = outside(t)
    if prior:
        # Round 51 has no external store. Prepare an inert fixture for the same fault injection.
        head.parent.mkdir(mode=0o700)
        head.write_bytes(bytes(32))
        head.chmod(0o600)
    t.assertEqual(head.stat().st_size, 32)
    t.assertEqual(head.stat().st_mode & 0o777, 0o600)
    old = (journal.read_bytes(), lock.read_bytes(), head.read_bytes())
    live = None
    if case == "peer_already_open":
        live = connect(t)
        live.__enter__()
        t.addCleanup(live.close)
    with connect(t) as c:
        barrier(t, c, t.target, "after", lambda: kill(c))
    pending = json.loads(journal.read_text())["records"][-1]
    t.assertEqual(pending["state"], "in_progress")
    if not prior:
        t.assertNotEqual(head.read_bytes(), old[2])
    t.target.write_text("independent save\n")
    if case in ("joint", "peer_already_open", "all"):
        journal.write_bytes(old[0])
        lock.write_bytes(old[1])
        if case == "all":
            head.write_bytes(old[2])
    elif case == "missing_local_pair":
        journal.unlink()
        lock.unlink()
    elif case == "external_missing":
        head.unlink()
    elif case == "external_old":
        head.write_bytes(old[2])
    elif case == "truncated":
        head.write_bytes(head.read_bytes()[:17])
    elif case == "bad_digest":
        b = head.read_bytes()
        head.write_bytes(bytes([b[0] ^ 1]) + b[1:])
    elif case in ("link", "alias"):
        saved = t.base / "saved"
        head.rename(saved)
        saved_before = snapshot(saved)
        if case == "link":
            head.symlink_to(saved)
        else:
            head.hardlink_to(saved)
            saved_before = snapshot(saved)
    elif case == "public_dir":
        head.parent.chmod(0o755)
    elif case == "public_file":
        head.chmod(0o644)
    elif case == "replaced_root":
        oldroot = t.base / "prior-root"
        t.project.rename(oldroot)
        t.project.mkdir()
        for p in oldroot.iterdir():
            p.rename(t.project / p.name)
    elif case == "changed_config":
        t.env["CODE_COMPANION_CONFIG_DIR"] = str(t.base / "second")
    else:
        raise ValueError(case)
    snap = snapshot(t.target)
    disk = journal.read_bytes() if journal.exists() else None

    def attempt(c):
        msg, err = write(c, "other.txt", "unwanted\n")
        _, read_err = c.call_tool("view_file", {"file_path": t.target.name})
        return err, "unavailable" in msg, not read_err

    if live is None:
        with connect(t) as c:
            result = attempt(c)
    else:
        result = attempt(live)
    after = journal.read_bytes() if journal.exists() else None
    checks = dict(
        refused=result[0],
        diagnostic=result[1],
        read_available=result[2],
        independent_safe=snapshot(t.target) == snap,
        no_write=not (t.project / "other.txt").exists(),
        original_history_untouched=after == disk,
    )
    if case in ("link", "alias"):
        checks["outside_safe"] = snapshot(saved) == saved_before
    return checks


def run(cases, fn):
    failed = 0
    binary = w.lab.digest(w.lab.BINARY)
    for case in cases:
        t = w.Link()
        try:
            checks = fn(t, case)
            ok = all(checks.values())
            row = dict(case=case, checks=checks, passed=ok)
        except Exception as exc:
            ok = False
            row = dict(
                case=case, passed=False, setup_or_assertion_error=type(exc).__name__
            )
            import traceback

            traceback.print_exc()
        finally:
            t.doCleanups()
        failed += int(not ok)
        print(
            json.dumps(
                dict(
                    binary=binary, workers=int(os.environ["TRIAL_TEST_WORKERS"]), **row
                )
            ),
            flush=True,
        )
    if failed:
        sys.exit(f"{failed} failed")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode not in ("prior", "candidate", "all"):
        raise ValueError(mode)
    run(
        ["all"] if mode == "all" else CASES,
        lambda t, case: check(t, case, mode == "prior"),
    )
