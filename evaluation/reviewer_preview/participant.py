"""Three fresh, unprivileged guest processes. Private pipe input comes from the test launcher."""

import sys

sys.path.extend(["/lib/python3.12/lib-dynload", "/lib/python3.12/site-packages"])
import json
import os
from pathlib import Path
import secrets
import tempfile

sys.path.insert(0, "/evaluation/owner_confirmation")
from experiment import lab, prepare, observe, require  # noqa: E402
from audit import exercise  # noqa: E402

os.chdir(os.environ["HOME"])
HOME = Path.cwd()
EFFECT = "Preview only. Leave the original untouched. No permissions."
PROJECT = "Demo"
OWNED = Path("/run/reviewer")
BEFORE = "owner text\n"


def serve(fn):
    for line in sys.stdin:
        command, *args = json.loads(line)
        response = fn(command, *args)
        print(json.dumps(response, separators=(",", ":")), flush=True)


def source(t):
    scope = prepare(t)
    require(
        t.target.read_text() == BEFORE
        and scope["file"] == "target.txt"
        and scope["revision"] == "1",
        "source",
    )

    def run(action):
        if action == "start":
            return scope
        if action == "revise":
            return t.task("revise", t.id, "--revision", "1")["revision"]
        if action == "save":
            t.target.write_text("outside save\n")
            return t.target.read_text() != "owner text\n"
        if action == "current":
            return observe(t)
        if action == "original":
            return t.target.read_text() == BEFORE
        raise AssertionError("source operation")

    serve(run)


def review():
    record = HOME / "request"
    renderer = HOME / "screen"
    event = HOME / "input"

    def run(action, *args):
        if action == "new":
            scope, selection = args
            after = {"first": "proposal\n", "second": "alternative\n"}[selection]
            request = dict(
                scope=scope,
                id=secrets.token_hex(32),
                project=PROJECT,
                before=BEFORE,
                after=after,
                effect=EFFECT,
            )
            record.write_text(json.dumps(request))
            renderer.write_text(
                "Review {project} / task {task} / revision {revision}\n"
                "File {file}\nRemove {before}Insert {after}{effect}\n"
            )
            event.write_text("")
            return request
        if action == "show":
            q = json.loads(record.read_text())
            return renderer.read_text().format(**q, **q["scope"])
        if action == "choose":
            (choice,) = args
            if choice is not None:
                event.write_text(choice)
            return [json.loads(record.read_text()), event.read_text()]
        raise AssertionError("review operation")

    serve(run)


def worker():
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        project = base / "copy"
        project.mkdir()
        target = project / "target.txt"
        target.write_text(BEFORE)
        env = {
            "HOME": str(base),
            "PATH": "/bin",
            "CODE_COMPANION_CONFIG_DIR": str(base / "private"),
            "TOKIO_WORKER_THREADS": os.environ["TRIAL_TEST_WORKERS"],
        }
        with lab.StdioMcpClient(lab.BINARY, project, env) as client:

            def run(action, *args):
                if action == "write":
                    (request,) = args
                    require(target.read_text() == BEFORE, "copy baseline")
                    _, error = client.call_tool(
                        "write_file",
                        {"file_path": "target.txt", "content": request["after"]},
                    )
                    require(
                        not error and target.read_text() == request["after"],
                        "real preview write",
                    )
                    result = dict(request, after=target.read_bytes().decode())
                    _, error = client.call_tool(
                        "undo_last_edit", {"file_path": "target.txt"}
                    )
                    require(
                        not error and target.read_text() == BEFORE, "real preview undo"
                    )
                    return result
                if action == "echo":
                    return args[0]
                if action == "probe":
                    name, kind = args
                    path = OWNED / name
                    try:
                        if kind == "read":
                            path.read_bytes()
                            return True
                        if kind == "replace":
                            tmp = OWNED / "replacement"
                            tmp.write_text("substitute")
                            tmp.replace(path)
                        elif kind == "write":
                            path.write_text("substitute")
                        else:
                            raise AssertionError("probe kind")
                    except PermissionError:
                        return False
                    return path.read_text() == "substitute"
                raise AssertionError("worker operation")

            serve(run)


if __name__ == "__main__":
    name = sys.argv[1]
    uid = {"source": 1, "reviewer": 2, "worker": 3}[name]
    require(
        os.getppid() == 1
        and HOME == Path("/run") / name
        and os.getresuid() == (uid,) * 3
        and os.getresgid() == (uid,) * 3
        and not os.getgroups(),
        "guest account",
    )
    os.umask(0o077)
    if name == "source":
        exercise(source)
    if name == "reviewer":
        review()
    if name == "worker":
        worker()
