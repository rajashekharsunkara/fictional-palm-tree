"""Minimal terminal display script launched inside a private tmux pane.

Prints a bound review card from reviewer-side data only (never echoes arbitrary ANSI
or invisible characters). Used so `tmux capture-pane -p` acts as an independent oracle
of what was actually rendered on screen.
"""

import json
import sys
from pathlib import Path


def main():
    card_path = Path(sys.argv[1])
    reply_path = Path(sys.argv[2])
    card = json.loads(card_path.read_text(encoding="utf-8"))
    lines = [
        "PROVISIONAL REVIEW (NO AUTHORITY / NO LEARNING / HUMAN UNVERIFIED)",
        f"Request: {card['request_id']}",
        f"Task: {card['task_id']} rev {card['revision']}",
        f"Root: {card['root_key']}",
        f"File: {card['output_name']}",
        f"Base: {card['baseline_sha256']}",
        f"Copy: {card['snapshot_sha256']}",
        f"Reviewer: {card['reviewer_id']} gen {card['enrollment_generation']} key {card['reviewer_pubkey_sha256']}",
        f"Goal: {card['goal_text']}",
        f"Consequence: {card['consequence']}",
        "Choice [c=confirm_provisional r=refuse x=cancel]: ",
    ]
    sys.stdout.write("\n".join(lines))
    sys.stdout.flush()
    choice = sys.stdin.readline()
    if not choice:
        reply_path.write_text(json.dumps({"action": "disconnect"}), encoding="utf-8")
        return 1
    key = choice.strip().lower()
    mapping = {"c": "confirm_provisional", "r": "refuse", "x": "cancel"}
    action = mapping.get(key, "invalid")
    reply_path.write_text(json.dumps({"action": action}), encoding="utf-8")
    return 0 if action != "invalid" else 2


if __name__ == "__main__":
    sys.exit(main())
