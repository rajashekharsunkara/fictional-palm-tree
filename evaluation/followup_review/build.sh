#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
mode=$2
p=$PWD/evaluation/stage1_parallel
case "$mode" in
  ordinary) name=lab ;;
  probe) name=probe ;;
  route) name=route ;;
  *) exit 2 ;;
esac
test ! -e "$out/$name"
python3 -B evaluation/parallel_review/assemble.py > "$out/$name"
cd "$(cat "$out/$name")/code-companion-rs"
git apply --whitespace=error "$p/attribution/followup_54/followup.patch"
git apply --whitespace=error "$p/writers/followup_54/candidate.patch"
if [[ $mode != ordinary ]]; then
    python3 -B - "$p/writers/followup_54" "$mode" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import build
src=Path("crates/cc-core/src/publish.rs")
text=src.read_text()
assert text.count("/* PAUSE */")==1
if sys.argv[2]=="route":
    site="return publish_unobserved(root, path, before, after);"
    assert text.count(site)==1
    text=text.replace(site,"boundary(route); "+site)
src.write_text(text.replace("/* PAUSE */",build.PROBE_PAUSE_BODY))
PY
fi
cargo build --offline --locked -p cc-cli
sha256sum target/debug/code-companion
if [[ $mode = ordinary ]]; then
    cargo clippy --workspace --all-targets --offline --locked -- -D warnings
    cargo test --workspace --offline --locked --no-fail-fast
    sha256sum target/debug/code-companion
fi
