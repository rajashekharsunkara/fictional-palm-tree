# Independent saves in ordinary workspaces · Linux experiment

**Do not deploy this backend.** The server and its real editor, checkpoint, journal and task observer run in temporary Cargo copies. Only those copies use [retain.rs](retain.rs). The product changes how ordinary file errors are reported. It still has the [Round 35 loss cases](../concurrent_workspace/).

## What survived

| Test | Product | Retention experiment |
|---|---:|---:|
| Two servers, stale history and queued restore | 11/11 | 11/11 |
| Save after last check, before mutation | 0/6 | [6/6](evidence/races-probe.json) |
| Save through the current path after mutation | 6/6 | [6/6](evidence/races-release.json) |
| Save through an older open file after mutation, visible at the original path | 3/6 | [0/6](evidence/races-release.json) |
| Original direct-path matrix | [20/29](evidence/product.json) | [23/29](evidence/comparison.json) |

The original test groups still exit nonzero on losses. In a separate [extraction exercise](evidence/extract-plain.json), every old-handle save could be read back in a new private file after closing the writer, reopening the server and attempting ordinary undo. All six extracted payloads matched the independent write. The output path and journal stayed unchanged. This cannot substitute for direct visibility. Whole-file write, line replacement and in-memory restore regressed on that measure. The corresponding [six pre-mutation cases](evidence/extract-probe.json) still refused the operation with no edit receipt and unchanged journal.

## Design and limits

* Only synthetic `target.txt` and `new.txt` in a disposable home are admitted. The owner controls the parent directory. The private store is a sibling of the served project. No service endpoint exposes an extraction tool. Use neither real projects nor real credentials here.
* Prepare new bytes privately and sync the expected identity, before digest and proposed digest. Move the existing directory entry without replacing another file. Check the moved identity and bytes, then publish without replacement. A failed check tries to return the moved file only if the name is free. A competing creation wins. A crash can leave the project path absent. Truncating the original file or keeping only a detached byte snapshot cannot preserve later writes through that file.
* Refuse unsupported modes, extra hard links, unexpected attributes, linked stores, separate filesystems and a full archive. The cap is eight operations with a 1 MiB per-file admission limit. An already-open writer can still enlarge a retained file beyond that limit. This is not a hard quota. A failed preparation can consume a slot. There is no automatic eviction.
* Stop all writers before offline extraction. The [test extractor](rescue.py) validates private directories, file identity, sizes and stable reads, and creates a separate owner-only output with no replacement. It reports incomplete records explicitly. Tests know which slot to inspect. There is no trusted discovery or review interface, automatic restoration, or protection from a hostile account owner.
* [Injected out-of-space errors](evidence/partial.json) expose a release blocker. Failure before installing the replacement returns the original. A failure immediately after installation leaves the new version visible and the original recoverable, but the activity log omits the write. A failed return value cannot represent every partial change. The test remains red.
* The lab uses checkpoint blob contents for two text fixtures. It does not establish Git filter, ACL, ownership, executable, nested workspace, or general file-type equivalence. The tests include four file permission modes, process kills at two points, an actual different filesystem, storage admission limits, path substitution and competing creation. Process kills do not simulate machine power loss. ENOSPC is injected into temporary builds without filling a real volume.

## Reproduce

Use a local Linux host with cached Rust dependencies, Git, Python, a reflink-capable Cargo directory and executable temporary storage. Here /var/tmp and /tmp were on different filesystems. Keep that distinction for the cross-device checks. The original comparison uses the ignored `code-companion-rs/target/round35` backup made from [these sources](../concurrent_workspace/evidence/sources.sha256). A clean branch checkout alone lacks the saved binary.

```bash
set -e
sha256sum --quiet -c evaluation/workspace_recovery/evidence/sources.sha256
(cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo build --release --offline --locked && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
lab=$(mktemp -d)
mkdir "$lab/product"
python3 -B evaluation/workspace_recovery/harness.py "$lab"
python3 -B evaluation/concurrent_workspace/build.py current "$lab/product/current"
for mode in plain probe fault; do
    python3 -B evaluation/workspace_recovery/build.py "$mode" "$lab/$mode"
done
for mode in plain probe; do
    STAGE1_BIN="$lab/$mode" python3 -B evaluation/workspace_recovery/recover.py "$mode"
done
STAGE1_BIN="$lab/probe" python3 -B evaluation/workspace_recovery/checks.py
STAGE1_BIN="$lab/probe" python3 -B evaluation/workspace_recovery/controls.py "$lab"
(cd evaluation/workspace_recovery && sha256sum --quiet -c SHA256SUMS)
```

Run these three checks separately. Each currently exits 1. The original matrix and prototype comparison both run all four original groups.

```bash
python3 -B evaluation/concurrent_workspace/matrix.py "$lab/product" current
```
```bash
python3 -B evaluation/workspace_recovery/compare.py "$lab"
```
```bash
STAGE1_BIN="$lab/probe" python3 -B evaluation/workspace_recovery/partial.py
```

The two release groups in the prototype use the timing-free debug copy. The two probe groups use pauses just before moving the original. The [production comparison](evidence/harness.txt) uses actual release executables. Faulty copies are confined to the fixture. They inject an unsafe fallback, changed modes, missing identity or no-replacement checks, and destruction of the retained inode. The extractor control uses a separate temporary script with its identity, size, link and overwrite checks removed.
