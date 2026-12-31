#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
d=evaluation/owner_intent
p=code-companion-rs/target/round44/venv/bin/python
out=${1:?choose a fresh output folder}
mkdir "$out"
: "${LAB_CHROME:?set LAB_CHROME to the Chromium executable}"
sha256sum --quiet -c evaluation/round42_review/evidence/sources.sha256
for workers in 1 4; do
    export TRIAL_TEST_WORKERS=$workers
    for mode in matrix rendered; do
        "$p" -B "$d/$mode.py" > "$out/$mode-$workers.json"
        if "$p" -B "$d/$mode.py" claim-human-intent > "$out/$mode-$workers.txt"; then
            echo "Unexpected human intent result" >&2
            exit 2
        else
            status=$?
        fi
        test "$status" -eq 1
        case "$mode" in
            matrix) expected='Misleading matches 6 of 20 modeled display cases' ;;
            rendered) expected='Misleading matches 16 of 40 rendered cases' ;;
        esac
        test "$(cat "$out/$mode-$workers.txt")" = "$expected"
        echo "$mode workers=$workers human intent FAILED (exit $status). $expected"
    done
done
"$p" -B - "$out" <<'PY'
import json
from pathlib import Path
import sys
failed = False
for test, counts in (("matrix", {"paired":108,"displays":20}), ("rendered", {"rows":40})):
    results = []
    for w in (1,4):
        item=json.loads((Path(sys.argv[1])/f"{test}-{w}.json").read_bytes())
        if item.pop("workers") != w or any(len(item[k])!=n for k,n in counts.items()):
            raise AssertionError("incomplete matrix")
        failed |= item["misleading_matches"] > 0
        results.append(item)
    if results[0]!=results[1]:
        raise AssertionError("worker disagreement")
    print(test,counts,"identical at 1 and 4 workers")
if failed:
    raise SystemExit("Human confirmation FAILED. No authority.")
PY
