#!/usr/bin/env bash
set -euo pipefail
d=$(realpath "$(dirname "$0")")
cd "$1/code-companion-rs"
target=crates/cc-storage/src/operations/anchor.rs
test "$(sha256sum crates/cc-storage/src/operations.rs | cut -d' ' -f1)" = a692bf078d322d4cd4ed2788c46717f6a85760e8648d4c2f711eadb9d3d39311
for kind in endpoint rollback receipt guarded; do
    python3 - "$kind" "$d/anchor.rs" "$target" <<'PY'
from pathlib import Path
import sys
s=Path(sys.argv[2]).read_text()
changes={
    'endpoint': ('authenticate(&peer)?;', ''),
    'rollback': ('&& self.previous[8..] == *d', '&& d.len() == 32'),
    'receipt': ('socket.read_exact(&mut ack).map_err(|_| unavailable())?;', 'let _ = socket.read_exact(&mut ack); ack[8..].copy_from_slice(local); ack[..8].copy_from_slice(&(u64::from_be_bytes(self.previous[..8].try_into().unwrap())+1).to_be_bytes());'),
}
if sys.argv[1]!='guarded':
    original, revised=changes[sys.argv[1]]
    assert s.count(original)==1
    s=s.replace(original,revised)
Path(sys.argv[3]).write_text(s)
PY
    cargo build --offline --locked -p cc-cli
    strip -o "../$kind" target/debug/code-companion
    sha256sum "$target" "../$kind"
done
cmp "$target" "$d/anchor.rs"
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
