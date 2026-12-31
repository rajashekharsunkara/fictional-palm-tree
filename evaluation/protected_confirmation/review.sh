#!/usr/bin/env bash
# One disposable task. No project arguments or credential files.
set -euo pipefail
cd "$(dirname "$0")/../.."
d=evaluation/protected_confirmation
build=code-companion-rs/target/round44
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
report=$("$sdk/build-tools/36.0.0/apksigner" verify --print-certs "$build/review.apk")
signer=$(awk '/^Signer #1 certificate SHA-256 digest:/{print $NF}' <<<"$report")
if [[ -z "$signer" || "$signer" != "$(cat "$build/signer.txt")" ]]; then
    echo 'Unexpected lab package signer. Stopped.' >&2
    exit 1
fi
unset STAGE1_BIN
export TMPDIR=/var/tmp
exec "$build/venv/bin/python" -IB "$d/verifier.py" "$build/signer.txt"
