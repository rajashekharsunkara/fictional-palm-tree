#!/usr/bin/env bash
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "$1")
workers=$2
vm="$out/vm/usr"
kernel="/boot/vmlinuz-$(uname -r)"
guest=$(mktemp -d "$out/guest-XXXXXX")
code-companion-rs/target/round44/venv/bin/python -IB "$d/image.py" "$guest/root" "$workers"
(cd "$guest/root" && find . -print0 | sort -z | cpio --quiet --null --owner=0:0 -o --format=newc > "$guest/initrd")
LD_LIBRARY_PATH="$vm/lib64" "$vm/bin/qemu-system-x86_64" -L "$vm/share/qemu" \
    -machine pc,accel=tcg -cpu max -m 768 -smp 2 -no-user-config -nodefaults \
    -display none -monitor none -nic none -serial stdio -no-reboot \
    -bios "$vm/share/seabios/bios-256k.bin" -kernel "$kernel" -initrd "$guest/initrd" \
    -append 'console=ttyS0 panic=-1 quiet rdinit=/init' < /dev/null > "$guest/boot.log"
python3 - "$guest/boot.log" <<'PY'
from pathlib import Path
import json,sys
log=Path(sys.argv[1]).read_text(errors="replace")
rows=[line.removeprefix("LAB_RESULT ") for line in log.splitlines() if line.startswith("LAB_RESULT ")]
if len(rows)!=1 or "LAB_FAILED" in log:
    print(log[-1800:],file=sys.stderr)
    sys.exit(1)
print(json.dumps(json.loads(rows[0]),indent=2))
PY
