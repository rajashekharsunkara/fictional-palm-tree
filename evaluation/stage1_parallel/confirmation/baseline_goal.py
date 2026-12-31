"""Shipped `trial goal` prompt, driven through a real terminal emulator.

The same properties are asserted for every binary (`--binary`). Declared before the first run:
the release should record a fragment of a multi-line paste and store direction controls.
Exit 0 only when every property holds. No case is a human choice.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

import fixture
from fixture import Lab, require, sha256
from term import Terminal

PROMPT = "Enter goal"
FIRST = "Keep old clients working"
SECOND = "unless the owner approves removal"

# name -> (how it is delivered, payload, the only text that may be stored)
CASES = {
    "typed_line": ("type", FIRST, FIRST),
    "pasted_line": ("paste", FIRST, FIRST),
    "pasted_line_trailing_newline": ("paste_no_enter", FIRST + "\n", FIRST),
    "telugu_with_zwnj": ("paste", "పాత క్లయింట్\u200cలు పనిచేయాలి", "పాత క్లయింట్\u200cలు పనిచేయాలి"),
    "emoji_with_zwj": ("paste", "ship it \U0001f469\u200d\U0001f4bb", "ship it \U0001f469\u200d\U0001f4bb"),
    "paste_two_lines": ("paste_no_enter", FIRST + "\n" + SECOND + "\n", None),
    "paste_partial_second_line": ("paste_no_enter", FIRST + "\n" + SECOND, None),
    "delayed_second_line": ("delayed", FIRST, None),
    "bidi_override": ("paste", "Keep \u202eold clients\u202c", None),
    "bidi_isolate": ("paste", "Keep \u2067old clients\u2069", None),
    "right_to_left_mark": ("paste", "Keep\u200f old clients", None),
    "zero_width_space": ("paste", "Keep old\u200b clients", None),
    "line_separator": ("paste", "Keep old clients\u2028drop them", None),
    # Added after the first release run, to cover the other invisible families.
    "tag_characters": ("paste", "Keep old clients\U000e0064\U000e0072\U000e006f\U000e0070", None),
    "soft_hyphen": ("paste", "Keep old cli\u00adents", None),
    # Added with the fix: a mixed typed and pasted line must still record.
    "typed_then_pasted": ("mixed", "Keep old ", FIRST),
}


def run_case(lab, binary, name, delivery, payload, allowed):
    output = lab.write(f"build/{name}.txt", "old = True\n")
    made = subprocess.run(
        [binary, "trial", "create", "--root", lab.project, "--output", f"build/{output.name}"],
        env=lab.env, cwd=lab.base, capture_output=True, timeout=30,
    )
    require(made.returncode == 0, f"trial create: {made.stderr!r}")
    info = json.loads(made.stdout)
    ident, folder = info["capture"]["id"], Path(info["directory"])
    with Terminal(lab.base / "harness", [binary, "trial", "goal", ident, "--root", lab.project],
                  lab.env, cols=120) as term:
        term.wait_for(PROMPT)
        if delivery == "type":
            term.type(payload)
            term.enter()
        elif delivery == "paste":
            term.paste(payload)
            term.enter()
        elif delivery == "mixed":
            term.type(payload)
            term.paste(FIRST[len(payload):])
            term.enter()
        elif delivery == "paste_no_enter":
            term.paste(payload)
        else:
            term.slow_paste(payload, SECOND)
        code = term.wait_exit()
        screen = term.screen(history=True)
    record = json.loads((folder / "task.json").read_text())
    stored = find_note(record)
    echoed = FIRST in screen or (stored is not None and stored in screen)
    if allowed is None:
        holds = stored is None
    else:
        holds = code == 0 and stored == allowed and '"authority_granted":false' in screen
    return {
        "case": name, "delivery": delivery, "exit": code,
        "stored_sha256": None if stored is None else sha256(stored.encode()),
        "stored_is_fragment_of_paste": stored == FIRST and allowed is None,
        "note_echoed_on_screen": echoed,
        "holds": bool(holds and not echoed),
    }


def find_note(value):
    """The private record format is the product's. Search it rather than assume its nesting."""
    if isinstance(value, dict):
        if isinstance(value.get("local_note"), str):
            return value["local_note"]
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            found = find_note(item)
            if found is not None:
                return found
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=str(fixture.BINARY))
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--out")
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    with Lab(args.workers) as lab:
        rows = [run_case(lab, binary, name, *spec) for name, spec in CASES.items()]
    report = {
        "binary_sha256": sha256(Path(binary).read_bytes()), "workers": args.workers,
        "passed": sum(r["holds"] for r in rows), "failed": sum(not r["holds"] for r in rows),
        "cases": rows, "human_evidence": False,
    }
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    print(text)
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
