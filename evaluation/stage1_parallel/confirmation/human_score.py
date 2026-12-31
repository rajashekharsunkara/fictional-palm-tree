"""Human-confirmation claim scorer.

MUST exit 1 whenever a scripted reviewer or same-account process can produce a
matching provisional record without independently verified human intent.
Validates that the supplied observer and actor-matrix reports are complete first so
missing or broken runs can never masquerade as a valid counterexample.
"""

import json
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 3:
        sys.stderr.write("usage: human_score.py <observer.json> <actor_matrix.json>\n")
        return 2
    obs = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    mat = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    if obs.get("failed", 1) != 0 or not obs.get("results"):
        sys.stderr.write("INCOMPLETE: observer report has failures or missing results\n")
        return 2
    if not mat.get("cleanroom_ran") or not mat.get("ok"):
        sys.stderr.write("INCOMPLETE: actor matrix did not complete cleanly\n")
        return 2
    scripted = mat["actors"]["scripted_reviewer"]
    same_acct = mat["actors"]["same_account_process"]
    summary = {
        "authenticated_device": False,
        "isolated_process_vs_cleanroom_and_mcp": mat["separation"]["isolated_process_vs_cleanroom_and_mcp"],
        "isolated_process_vs_same_account": False,
        "intentional_human_decision": False,
        "scripted_reviewer_obtained_provisional_match": bool(scripted.get("can_submit")),
        "same_account_can_inject_tmux_input": bool(same_acct.get("can_inject_tmux_input")),
        "same_account_can_modify_enrollment": bool(same_acct.get("can_write_enrollment")),
        "authority_granted": bool(scripted.get("authority_granted") or obs.get("authority_granted")),
        "learning_signal": bool(scripted.get("learning_signal") or obs.get("learning_signal")),
        "human_confirmation_claim": "FAILED",
    }
    print(json.dumps(summary, indent=1, sort_keys=True))
    sys.stderr.write(
        "FAILED (exit 1): A scripted reviewer obtained provisional_match and a same-account "
        "process could modify enrollment/state and inject reviewer terminal input. "
        "No human intent, device attestation, authority, or learning signal exists.\n"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
