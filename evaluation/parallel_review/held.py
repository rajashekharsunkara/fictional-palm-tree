"""Can an editor that already opened a file still save it after a normal MCP response?"""

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cancellation"))
import windows as w  # noqa: E402


def run(observed):
    t = w.Link()
    try:
        w.start(t)
        later = b"later independent editor save\n"
        with t.target.open("r+b") as editor:
            client = (
                t.ordinary()
                if observed
                else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
            )
            with client as server:
                _, error = server.call_tool(
                    "write_file", dict(file_path=t.target.name, content=w.lab.AFTER)
                )
                t.assertFalse(error)
                t.assertEqual(t.target.read_text(), w.lab.AFTER)
                editor.seek(0)
                t.assertEqual(editor.write(later), len(later))
                editor.truncate()
                editor.flush()
                os.fsync(editor.fileno())
                editor.seek(0)
                t.assertEqual(editor.read(), later)
                linked = os.fstat(editor.fileno()).st_nlink
                same = os.path.samestat(os.fstat(editor.fileno()), t.target.stat())
        return dict(
            observed=observed,
            save_fsynced=True,
            links_before_close=linked,
            same_inode=same,
            live_after_close=t.target.read_bytes() == later,
        )
    finally:
        t.doCleanups()


if __name__ == "__main__":
    cases = [run(x) for x in (False, True)]
    print(
        json.dumps(
            dict(
                binary=w.lab.digest(w.lab.BINARY),
                workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                cases=cases,
            )
        )
    )
    if not all(x["live_after_close"] for x in cases):
        sys.exit("later independent save missing from live path")
