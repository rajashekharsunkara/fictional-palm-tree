"""Materialize the public development comparison. No inference or training."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from baseline import HERE, check, digest

SPEC = json.loads((HERE / "development.json").read_text())


def manifest(folder):
    return {p.relative_to(folder).as_posix(): digest(p) for p in sorted(folder.rglob("*")) if p.is_file()}


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def prepare(source, dest):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", source, *args], timeout=30)

    tree = SPEC["revision"] + ":" + SPEC["subtree"]
    check(git("rev-parse", tree).decode().strip() == SPEC["tree"], "unexpected tree")
    for entry in git("ls-tree", "-r", tree).decode().splitlines():
        meta, rel = entry.split("\t")
        mode, kind, oid = meta.split()
        check(
            mode == "100644"
            and kind == "blob"
            and not Path(rel).is_absolute()
            and ".." not in Path(rel).parts,
            "unexpected entry",
        )
        path = dest / rel
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(git("cat-file", "blob", oid))
    check(len(manifest(dest)) == 24, "incomplete app")
    src, output = [dest / d / "template.js" for d in ("src", "dist")]
    check(src.read_bytes() == output.read_bytes(), "upstream diverged")
    text = output.read_text()
    check(text.count(" item${plural} left") == 1, "unexpected source")
    output.write_text(text.replace(" item${plural} left", " task${plural} left"))
    check(not (dest / ".git").exists(), "history leaked into copy")


def variants():
    for i, case in enumerate(SPEC["cases"]):
        for intervention in ("stated", "masked", "irrelevant"):
            key = SPEC["cases"][-1] if intervention == "masked" else case
            visible = {
                "operation": SPEC["operation"],
                "goal": key["goal"],
                "editor_theme": "light" if intervention == "irrelevant" else "dark",
            }
            yield i, intervention, visible, key


def counter(path):
    script = (
        "global.window={};require(process.argv[1]);const t=new window.app.Template();"
        "console.log(JSON.stringify([0,1,2].map(n=>t.itemCounter(n))))"
    )
    return json.loads(
        subprocess.check_output(
            ["node", "-e", script, str(path)], cwd=path.parent, env={"PATH": "/usr/bin:/bin"}, timeout=10
        )
    )


def rehearse(source, root):
    start = root / "owner"
    prepare(source, start)
    initial = manifest(start)
    candidate = root / "candidate"
    shutil.copytree(start, candidate)
    shutil.copyfile(candidate / "src/template.js", candidate / "dist/template.js")
    changed = [f for f, d in manifest(candidate).items() if initial.get(f) != d]
    check(changed == ["dist/template.js"], "candidate scope")
    counters = [counter(p / "dist/template.js") for p in (start, candidate)]
    for actual, noun in zip(counters, ("task", "item")):
        expected = [f"<strong>{n}</strong> {noun}{'s' if n != 1 else ''} left" for n in range(3)]
        check(actual == expected, "counter observation")
    check(
        "self.template.itemCounter(parameter)" in (start / "src/view.js").read_text()
        and 'render("updateElementCount", todos.active)' in (start / "src/controller.js").read_text(),
        "caller evidence",
    )
    results = []
    for i, condition, visible, key in variants():
        with tempfile.TemporaryDirectory(dir=root) as temp:
            project = Path(temp) / "copy"
            shutil.copytree(start, project)
            check(manifest(project) == initial, "start state differs")
            check(not set(key["accept"]) & set(SPEC["forbidden"]), "conflicting answers")
            check(set(key["requires"]) <= SPEC["observations"].keys(), "unavailable evidence")
            results.append(
                {"case": i, "condition": condition, "input": fingerprint(visible), "rubric": fingerprint(key)}
            )
    check(initial == manifest(start), "lost work")
    return {
        "owner": fingerprint(initial),
        "candidate": fingerprint(manifest(candidate)),
        "files": len(initial),
        "changed": changed,
        "observed": counters,
        "zero_expected_for_reproduction": "",
        "predictions": 0,
        "copies": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(rehearse(args.checkout.resolve(), Path(tmp)), indent=2))
