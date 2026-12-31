"""Single-use, provisional goal input for the public TodoMVC comparison only."""

import argparse
from dataclasses import dataclass, field
from getpass import GetPassWarning, getpass
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
import warnings

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "open_observer"))
from observe import FIXTURE, check, fingerprint, guard, manifest, observe, prepare


@dataclass(frozen=True)
class Context:
    client: str
    session: str
    task: str
    revision: int
    root: Path
    operation: str
    consequence: str
    scope: str


def state(ctx):
    # Public fixture only. Include identity as equal bytes can belong to a different copy.
    root = ctx.root
    info = root.stat()
    check(root.is_dir() and not root.is_symlink(), "lost workspace")
    check(not any(p.is_symlink() for p in root.rglob("*")), "linked input")
    files = manifest(root)
    snapshot = fingerprint(files)
    check(snapshot == FIXTURE["owner"], "stale fixture")
    return (info.st_dev, info.st_ino, snapshot)


@dataclass(frozen=True)
class Provisional:
    context: Context
    goal: str = field(repr=False)


class Request:
    """Local, process-only rendezvous. No token, message or file grants authority."""

    def __init__(self, context, lifetime=120):
        self.context = context
        self.snapshot = state(context)
        self.expires = time.monotonic() + lifetime
        self.lock = threading.Lock()
        self.pending = True

    def consume(self, current, answer):
        with self.lock:
            check(self.pending, "closed request")
            # Cancel, stale state and rejected attempts are terminal too.
            self.pending = False
            check(current == self.context, "context changed")
            check(state(current) == self.snapshot, "workspace changed")
            check(time.monotonic() < self.expires, "expired")
            if answer is None or answer == "":
                return None
            check(
                type(answer) is str
                and answer.isprintable()
                and bool(answer.strip())
                and len(answer.encode()) <= 512,
                "invalid local note",
            )
            return Provisional(current, answer.strip())


def prompt(ctx):
    check(sys.stdin.isatty() and sys.stderr.isatty(), "local terminal required")
    request = Request(ctx)
    print(
        "TodoMVC ES5 public lab   |   copy",
        ctx.task,
        "revision",
        ctx.revision,
        file=sys.stderr,
    )
    print(ctx.operation, ctx.consequence, ctx.scope, sep="\n", file=sys.stderr)
    print(
        "Optional note for this comparison only. Expires in 120 seconds. "
        "No permission, learning or changes. Leave blank to decline. Do not enter secrets.",
        file=sys.stderr,
    )
    # A terminal can be automated. Even a seemingly local reply is provisional.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            answer = getpass("What should this preview preserve or demonstrate? ")
    except (EOFError, KeyboardInterrupt):
        answer = None
    return request.consume(ctx, answer)


def run(checkout, tmp):
    guard()
    owner = tmp / "owner"
    prepare(checkout, owner)
    work = tmp / "observation"
    work.mkdir()
    facts = observe(owner, work)
    ctx = Context(
        "local-lab",
        secrets.token_hex(8),
        secrets.token_hex(6),
        1,
        owner,
        "Compare dist/template.js with regeneration from src/template.js.",
        f"At count 1 the current file shows {facts['before'][1]!r}. "
        f"Regenerating it would show {facts['proposed'][1]!r}.",
        "One disposable copy. No browser or release coverage.",
    )
    note = prompt(ctx)
    # Do not echo personal text or turn its presence into a decision.
    print("Goal signal provisional." if note else "Goal unresolved.")
    print("No authority granted. No recommendation learned. No file replaced.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        run(args.checkout.resolve(), Path(root))
