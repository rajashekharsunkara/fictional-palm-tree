# Review of Rounds 38–41 and owner input experiment

**Use these experiments only on disposable Linux projects.** The four rounds arrived as local changes. Attribution follows the project record and the saved before/after copies. The checkout has no separate commits identifying who wrote individual lines.

All earlier evaluation manifests verified on the files they list. The Round 38 source manifest omits four deeper Rust files under `task/linux/` and `trial/linux/`. Direct comparisons found those files identical in the Round 37 and 38 backups and the current checkout. [The new recursive inventory](evidence/sources.sha256) includes them. The Round 39–41 `sources.sha256` files list two earlier lab inputs only. Separate evaluation manifests cover those rounds' own scripts. I did not repeat every hardware, mount, timing or negative-control experiment from those rounds.

## Findings

| Round | What I could reproduce | Decision |
|---|---|---|
| 38 · Operation IDs | The two added integration tests detected the previous implementation. [Restart discovery](evidence/discovery.json) and [interrupted finalization](evidence/finalization.json) ran again on the revised code. [Eight additional cases](evidence/journal-before.json) all reported completed on the saved Round 38 executable. | Keep the IDs. Require a matching entry for each completed mutation. Missing IDs, mixed old records and rotation cannot prove completion. [After correction](evidence/audit.json). |
| 39 · Writers | [18 schedules](evidence/matrix.json) reproduced in the rebuilt lease experiment. | Useful controlled result. Real clients can hold a writable descriptor while idle. Refusing all such clients has a compatibility cost. |
| 40 · Shipping decision | [30 schedules](evidence/schedules.json) reproduced. [Their compatibility wrapper](evidence/compat.json) gives both entire groups zero credit on the first assertion in each. [Running the 18 cases individually](evidence/compat-all.json) reproduced 12 failures at the expected file state and six missing timing events. | Holding the candidate was right. Only the independent run establishes all 18 setup failures. These cases never reached the intended competing save. |
| 41 · Bounded storage | Rebuilt the original probe and reproduced [18 sealing](evidence/sealing.json), [7 storage](evidence/quotas.json) and [20 privacy](evidence/privacy.json) cases. [Two new rollback cases](evidence/permissions-before.json) changed an independent 0600 file to 0644. | The original rollback restored a mode even when it had never sealed the file. A [separate lab overlay](permissions.py) restores only its own seal after checking the pinned identity and current mode. [Both new cases passed](evidence/permissions-after.json). Do not ship either backend. |

The permissions overlay was tested during review against the Round 38 sources. It retains the [sealing](evidence/guarded-sealing.json), [quota](evidence/guarded-quotas.json), [privacy](evidence/guarded-privacy.json) and [pre-mutation recovery](evidence/guarded-recover.json) checks. There is still a check-to-change interval. Mode bits cannot establish resistance to a hostile same-account process. A shared volume needs independent limits on growth through already-open files.

## Inherited undo bugs

[Round 37](evidence/preimage-round37.json) and [Round 38](evidence/prior-before.json) both removed an existing ignored file and an existing .pyc file because Git had never captured them. Both also restored from an inconsistent original digest. The [new guard](evidence/preimage.json) checks for agreement under the checkpoint lock. A mismatch leaves the current file and pending record untouched. This does not authenticate the journal or recover missing bytes.

[Round 37](evidence/batch-round37.json) and [Round 38](evidence/batch-before.json) also failed to undo a pytest edit on two text files. The checkpoint rejected the first cache entry. [The revised release](evidence/batch.json) recorded six observations, restored both text files, retained all four cache files and refused further cache-only undo. Altering one original digest invalidated both the command and restore evidence. [Targeted bytecode undo](evidence/cache.json) also stopped deleting excluded command output. Both [older](evidence/cache-round37.json) [builds](evidence/cache-round38.json) deleted it.

The revised task check is conservative. An aged-out or legacy operation can become unknown. For an undo, each recorded file must correspond to a reversed mutation in the bound entry. The journal still binds undo IDs at record level. It cannot resolve every ambiguous mapping between several separate undos of identical bytes. No check establishes authorship.

## Can a process speak for the owner?

[The same-account experiment](identity.py) uses a real local task read and revision, synthetic reviewer and broker processes, and local Unix sockets. The test driver supplies both contexts and pins live child process IDs. The broker and reviewer check kernel peer identities. A single-use record is created on the first response and checked by a new broker for a duplicate. The complete request includes consequence, version, operation, workspace, file digest, task, client, session, revision, expiry and nonce. A modified request is rejected. Disabling the corresponding check must admit the test input. A declined response has its own result.

[One worker](evidence/process-1.json) and [four workers](evidence/process-4.json) produced identical outcomes. These controls prove a narrower property than human confirmation. A scripted reviewer produced a valid response. A same-account worker changed the private marker. The [existing access test](evidence/access.json) separately verified the MCP and Verify restrictions. The [separate UID attempt](evidence/uid.txt) failed before running any role tests. This session reports NoNewPrivs and denied the user mapping. The Round 40 mapping command was also denied here. No product action or promotion follows from any reply. The test driver and static display text are fixtures. No protected UI, live decision service, power-loss recovery or separate human identity has been established.

## Reproduce

Use Linux, an executable temporary folder outside Git, distinct devices for /tmp and /var/tmp, Cargo's cached dependencies and default test profile, Git, pytest, Chromium and working Bubblewrap. Prior comparisons require the ignored Round 37 and 38 backups. The historical lab rebuilds were run on the exact Round 38 sources before changing Rust. Retain historical manifests. Finish Cargo builds before copying debug caches.

```bash
set -e
export CC=/usr/bin/gcc CXX=/usr/bin/g++
d=evaluation/round42_review
sha256sum --quiet -c "$d/evidence/sources.sha256"
(cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo build --release --locked --offline && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
lab=$(mktemp -d)
mkdir "$lab/product"
python3 -B "$d/audit.py" journal
for name in batch cache preimage; do python3 -B "$d/$name.py"; done
for w in 1 4; do TRIAL_TEST_WORKERS=$w python3 -B "$d/identity.py" pid; done
python3 -B evaluation/goal_channel/access.py
python3 -B evaluation/restart_discovery/harness.py "$lab"
python3 -B evaluation/restart_discovery/build.py probe "$lab/restart"
for name in discovery finalization; do STAGE1_BIN="$lab/restart" python3 -B "evaluation/restart_discovery/$name.py"; done
python3 -B evaluation/partial_operations/release.py
for name in windows undo association legacy commands; do python3 -B "evaluation/cancellation/$name.py"; done
python3 -B evaluation/workspace_task/exercise.py
python3 -B code-companion-rs/scripts/e2e_smoke.py --bin "$PWD/code-companion-rs/target/release/code-companion"
python3 -B evaluation/concurrent_workspace/build.py current "$lab/product/current"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
```

Historical lab commands in the source snapshot under review follow. The overlays never install a server.

```bash
python3 -B evaluation/active_writer/build.py lease "$lab/lease"
STAGE1_BIN="$lab/lease" python3 -B evaluation/active_writer/matrix.py
python3 -B evaluation/writer_decision/build.py candidate "$lab/candidate"
for name in schedules compat; do STAGE1_BIN="$lab/candidate" python3 -B "evaluation/writer_decision/$name.py"; done
python3 -B evaluation/bounded_retention/build.py probe "$lab/probe"
python3 -B "$d/permissions.py" "$lab/guarded"
for variant in probe guarded; do
    for name in privacy sealing quotas; do STAGE1_BIN="$lab/$variant" python3 -B "evaluation/bounded_retention/$name.py"; done
done
STAGE1_BIN="$lab/guarded" python3 -B "$d/audit.py" permissions
STAGE1_BIN="$lab/guarded" python3 -B evaluation/bounded_retention/recover.py probe
```

Run each of the following separately. Preserve the nonzero exits. The UID test requires a host that allows multiple assigned subordinate IDs and private mounts. A prerequisite failure provides no positive evidence.

```bash
STAGE1_BIN="$lab/candidate" python3 -B "$d/audit.py" compatibility
STAGE1_BIN="$lab/probe" python3 -B "$d/audit.py" permissions
STAGE1_BIN="$PWD/code-companion-rs/target/round38/code-companion" python3 -B "$d/audit.py" journal
# Repeat each script against both saved binaries.
STAGE1_BIN="$PWD/code-companion-rs/target/round37/code-companion" python3 -B "$d/preimage.py"
STAGE1_BIN="$PWD/code-companion-rs/target/round38/code-companion" python3 -B "$d/cache.py"
STAGE1_BIN="$PWD/code-companion-rs/target/round38/code-companion" python3 -B "$d/batch.py"
python3 -B evaluation/concurrent_workspace/matrix.py "$lab/product" current
python3 -B "$d/identity.py" uid
```
