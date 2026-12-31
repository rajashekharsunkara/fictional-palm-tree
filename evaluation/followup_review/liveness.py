"""Test lock replacement while an instrumented local server is demonstrably alive."""

import fcntl
import hashlib
import json
import sys
import tempfile
from pathlib import Path

P = Path(__file__).resolve().parents[1] / "stage1_parallel"
sys.path.insert(0, str(P / "attribution/followup_54"))
import test_live_and_preimage as a  # noqa: E402


def held(path):
    with path.open("rb") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def exercise(root, main, probe, n, replace):
    ws, cfg, pause = [root / name for name in ("ws", "cfg", "pause")]
    for path in (ws, cfg, pause):
        path.mkdir(mode=0o700)
    target = ws / "target.txt"
    target.write_text(a.BEFORE)
    with a.McpClient(probe, ws, a.make_env(cfg, n, pause)) as writer:
        assert not writer.call_tool(
            "write_file", {"file_path": target.name, "content": a.AFTER}
        )[1]
        (pause / "armed").touch()
        writer.send_tool(90, "undo_last_edit", {"file_path": target.name})
        try:
            a.until(
                lambda: (
                    (pause / "entered").is_file()
                    and (pause / "entered").read_text() == "undo"
                )
            )
            rec = a.read_ops(ws)["records"][-1]
            assert rec["state"] == "in_progress"
            lock = ws / ".code-companion/op_sessions" / (rec["session_id"] + ".lock")
            assert held(lock)
            original = lock
            if replace:
                original = lock.with_suffix(".prior")
                lock.rename(original)
                lock.touch(mode=0o600)
                assert not held(lock) and not lock.samefile(original)
            with a.McpClient(main, ws, a.make_env(cfg, n)) as peer:
                mid = a.read_ops(ws)["records"][-1]
                assert mid["operation_id"] == rec["operation_id"]
                msg, err = peer.call_tool("undo_last_edit", {"file_path": target.name})
                assert (
                    writer._proc.poll() is None
                    and held(original)
                    and target.read_text() == a.AFTER
                )
                assert err
                outcome = dict(
                    workers=n,
                    replaced=replace,
                    writer_alive=True,
                    original_held=True,
                    state_at_peer_start=mid["state"],
                    peer_refused=err,
                    reported_interrupted="interrupted" in msg.lower(),
                    reported_live="in progress" in msg.lower(),
                )
        finally:
            (pause / "resume").touch()
        reply = writer.wait_id(90)
        outcome["writer_error"] = bool(reply["result"].get("isError"))
        outcome["undo_bytes_visible"] = target.read_text() == a.BEFORE
        outcome["final_state"] = a.read_ops(ws)["records"][-1]["state"]
        outcome["correct"] = (
            mid["state"] == "in_progress"
            and not outcome["reported_interrupted"]
            and (
                replace
                or (
                    outcome["reported_live"]
                    and not outcome["writer_error"]
                    and outcome["undo_bytes_visible"]
                    and outcome["final_state"] == "completed"
                )
            )
        )
    return outcome


if __name__ == "__main__":
    main, probe = map(Path, sys.argv[1:3])
    rows = []
    for n in (1, 4):
        for change in (False, True):
            with tempfile.TemporaryDirectory() as temp:
                rows.append(exercise(Path(temp), main, probe, n, change))
    print(
        json.dumps(
            dict(
                hashes=[
                    hashlib.sha256(p.read_bytes()).hexdigest() for p in (main, probe)
                ],
                rows=rows,
            ),
            indent=2,
        )
    )
    sys.exit(0 if all(r["correct"] for r in rows) else 1)
