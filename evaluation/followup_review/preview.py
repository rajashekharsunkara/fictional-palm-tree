"""Independent check of both live-byte preservation and actual replacement success."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage1_parallel/writers"))
import preview_compare as pc  # noqa: E402


def case(binary, workers, when, seed, tool):
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        root = base / "project"
        (root / "dist").mkdir(parents=True)
        source = root / "dist/target.txt"
        source.write_text(pc.BEFORE)
        sibling = root / "other.txt"
        sibling.write_text("unchanged\n")
        home = base / "home"
        home.mkdir(mode=0o700)
        env = dict(
            os.environ,
            HOME=str(home),
            TMPDIR=temp,
            CODE_COMPANION_CONFIG_DIR=str(home / ".config/code-companion"),
            TOKIO_WORKER_THREADS=str(workers),
            TRIAL_TEST_WORKERS=str(workers),
        )
        trial = pc.run_cli(
            binary,
            env,
            "trial",
            "create",
            "--root",
            str(root),
            "--output",
            "dist/target.txt",
        )
        work = Path(trial["directory"]) / "work"
        dest = work / trial["file"]
        exists = dest.exists()
        with source.open("r+b", buffering=0) as editor:

            def save():
                editor.seek(0)
                assert editor.write(pc.OTHER.encode()) == len(pc.OTHER.encode())
                editor.truncate()
                os.fsync(editor.fileno())

            with pc.Client(
                [str(binary), "trial", "serve", trial["capture"]["id"]],
                cwd=work,
                env=env,
            ) as c:
                offered = sorted(t["name"] for t in c._rpc("tools/list", {})["tools"])
                if seed:
                    assert not c.call_tool(
                        "write_file", dict(file_path=trial["file"], content=pc.BEFORE)
                    )[1]
                    assert dest.read_text() == pc.BEFORE
                if when == "before":
                    save()
                if tool == "write_file":
                    msg, err = c.call_tool(
                        tool, dict(file_path=trial["file"], content=pc.AFTER)
                    )
                else:
                    msg, err = c.call_tool(
                        "replace_lines",
                        dict(
                            file_path=trial["file"],
                            start_line=1,
                            end_line=1,
                            replacement_content=pc.AFTER,
                        ),
                    )
            if when == "after":
                save()
            linked = os.path.samestat(os.fstat(editor.fileno()), source.stat())
        preserved = (
            linked
            and source.read_text() == pc.OTHER
            and sibling.read_text() == "unchanged\n"
        )
        intended = dest.exists() and dest.read_text() == pc.AFTER
        return dict(
            workers=workers,
            save=when,
            seeded=seed,
            tool=tool,
            offered=offered,
            initial_output_exists=exists,
            error=err,
            pending_refusal="undo or reset" in msg.lower(),
            missing_diagnostic=any(
                word in msg.lower()
                for word in ("not found", "no such file", "does not exist")
            ),
            original_preserved=preserved,
            trial_matches=intended,
            useful=preserved and intended and not err,
        )


if __name__ == "__main__":
    binary = Path(sys.argv[1])
    rows = [
        case(binary, n, t, s, tool)
        for n in (1, 4)
        for t in ("before", "after")
        for s in (False, True)
        for tool in ("replace_lines", "write_file")
    ]
    print(
        json.dumps(
            dict(binary=hashlib.sha256(binary.read_bytes()).hexdigest(), rows=rows),
            indent=2,
        )
    )
    sys.exit(0 if all(row["useful"] for row in rows) else 1)
