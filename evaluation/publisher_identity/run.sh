#!/usr/bin/env bash
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "$1")
workers=$2
sha256sum --quiet -c evaluation/enrollment/evidence/inputs.sha256
sha256sum --quiet -c evaluation/round42_review/evidence/sources.sha256
(cd evaluation/reviewer_preview && sha256sum --quiet -c SHA256SUMS)
(cd evaluation/enrollment && sha256sum --quiet -c SHA256SUMS)
test "$(sha256sum code-companion-rs/target/release/code-companion | cut -d ' ' -f1)" = 0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4
vm="$out/vm/usr"
kernel="/boot/vmlinuz-$(uname -r)"
guest=$(mktemp -d "$3/guest-XXXXXX")
code-companion-rs/target/round44/venv/bin/python -IB "$d/../enrollment/image.py" "$guest/root" "$workers"
install -m 755 /usr/bin/git "$guest/root/bin/git"
for lib in /lib64/libpcre2-8.so.0 /lib64/libz.so.1; do
    install -m 755 "$lib" "$guest/root$lib"
done
mkdir -p "$guest/root/usr/share/git-core/templates"
lab=$(cat "$out/lab")
(cd "$d/../recovery_witness" && sha256sum --quiet -c SHA256SUMS)
(cd "$lab" && sha256sum --quiet -c "$d/evidence/binaries.sha256")
cp "$d/../recovery_witness/guest.py" "$guest/root/prior.py"
cp "$d/../recovery_witness/witness.py" "$d"/{guest,authority}.py "$guest/root/"
echo "$guest" >&2
for binary in guarded endpoint rollback receipt; do install -m 755 "$lab/$binary" "$guest/root/bin/$binary"; done
(cd "$guest/root" && find . -print0 | sort -z | cpio --quiet --null --owner=0:0 -o --format=newc > "$guest/initrd")
LD_LIBRARY_PATH="$vm/lib64" "$vm/bin/qemu-system-x86_64" -L "$vm/share/qemu" \
    -machine pc,accel=tcg -cpu max -m 1280 -smp 2 -no-user-config -nodefaults \
    -display none -monitor none -nic none -serial stdio -no-reboot \
    -bios "$vm/share/seabios/bios-256k.bin" -kernel "$kernel" -initrd "$guest/initrd" \
    -append 'console=ttyS0 panic=-1 quiet rdinit=/init' < /dev/null > "$guest/boot.log"
python3 - "$guest/boot.log" <<'PY'
from pathlib import Path
import json,sys
log=Path(sys.argv[1]).read_text(errors="replace")
rows=[line.removeprefix("LAB_RESULT ") for line in log.splitlines() if line.startswith("LAB_RESULT ")]
if len(rows)!=1 or "LAB_FAILED" in log:
    print("\n".join(log.splitlines()[-16:]),file=sys.stderr)
    sys.exit(1)
print(json.dumps(json.loads(rows[0]),indent=2))
PY
