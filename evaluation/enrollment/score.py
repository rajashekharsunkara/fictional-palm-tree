"""Keep the failing comparison explicit. Never use this script to certify owner intent."""

from pathlib import Path
import sys
import json

mode, first, second = sys.argv[1:]
one, four = [json.loads(Path(path).read_text()) for path in (first, second)]
if (one.pop("workers"), four.pop("workers")) != (1, 4) or one != four:
    raise SystemExit("worker mismatch")
prior = one["identities"]
controls = one["enrollment"]["cases"]
if (len(prior), len(controls), sum("disabled" in r for r in prior)) != (19, 36, 17):
    raise SystemExit("incomplete comparison")
if len({row["case"] for row in controls}) != 36 or any(
    r["disabled"] == r["actual"] for r in controls
):
    raise SystemExit("missing or insensitive control")
if one["owner_proven"] or one["authority_granted"]:
    raise SystemExit("unexpected authority")
if mode == "database-only":
    result = one["enrollment"]["database_only_both_restored"]
    print("Both stores restored. Database-only result", result)
    if result in ("provisional", "declined"):
        raise SystemExit(1)
elif mode == "guest":
    print(
        "Matching scripted cases at both worker settings. Prior 19. Paired enrollment tests 36."
    )
    print("No independent human or owner evidence.")
else:
    raise SystemExit("Use guest or database-only")
