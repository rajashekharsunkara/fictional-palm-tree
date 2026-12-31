#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
group=$2
p=$PWD/evaluation/stage1_parallel
r=$out/$group
mkdir "$r"
bin=$(cat "$out/lab")/code-companion-rs/target/debug/code-companion
probe=$(cat "$out/probe")/code-companion-rs/target/debug/code-companion
test -x "$bin"
test -x "$probe"
export STAGE1_BIN="$bin" PYTHONDONTWRITEBYTECODE=1
rc=0
record() {
    local label="$1" status=0
    shift
    if "$@" > "$r/$label.stdout" 2> "$r/$label.stderr"; then
        status=0
    else
        status=$?
        rc=1
    fi
    printf '%s %s\n' "$label" "$status" | tee -a "$r/status"
}
for n in 1 4; do
    export TRIAL_TEST_WORKERS=$n TOKIO_WORKER_THREADS=$n
    case "$group" in
    integration)
        record held$n python3 -B evaluation/parallel_review/held.py
        record detail$n python3 -B "$p/writers/followup_54/held_detail.py" --bin "$bin" --workers "$n" --label combined --routes write,replace,undo,restart,delete,remove --out "$r/detail$n.json"
        record live$n python3 -B "$p/attribution/followup_54/test_live_and_preimage.py" --bin "$bin" --probe-bin "$probe" --workers "$n" --out "$r/live$n.json"
        record overlap$n env STAGE1_BIN="$probe" python3 -B evaluation/concurrent_workspace/clients.py probe
        record ordinary$n python3 -B evaluation/concurrent_workspace/clients.py release
        record acceptance$n python3 -B "$p/acceptance/followup_54/run_acceptance_v2.py" --binary "$bin" --workers "$n" --mode full --label combined --out "$r/ac$n"
        record rollback$n python3 -B evaluation/unfinished_recovery/rollback.py
        ;;
    writers)
        record preview$n python3 -B "$p/writers/followup_54/preview_54.py" --bin "$bin" --workers "$n" --label combined --out "$r/preview$n.json"
        record matrix$n python3 -B "$p/writers/suite.py" matrix --plain "$bin" --probe "$probe" --workers "$n" --label combined --out "$r/matrix$n.json"
        record extended$n python3 -B "$p/writers/followup_54/extended_54.py" --plain "$bin" --probe "$probe" --workers "$n" --label combined --out "$r/extended$n.json"
        ;;
    review)
        c=$p/confirmation
        record goals$n python3 -B "$c/baseline_goal.py" --binary "$bin" --workers "$n" --out "$r/goals$n.json"
        record ext$n python3 -B "$c/goal_extended.py" --binary "$bin" --workers "$n" --out "$r/ext$n.json"
        record observer$n python3 -B "$c/observer_tests.py" --try-bwrap --binary "$bin" --workers "$n" --out "$r/observer$n.json"
        record actors$n python3 -B "$c/actor_matrix.py" --binary "$bin" --workers "$n" --out "$r/actors$n.json"
        record human$n python3 -B "$c/followup_54/human_score.py" "$r/observer$n.json" "$r/actors$n.json"
        ;;
    *) exit 2 ;;
    esac
done
exit "$rc"
