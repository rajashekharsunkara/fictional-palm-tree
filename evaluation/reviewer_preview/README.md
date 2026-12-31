# Round 49 · Reviewer-originated preview

## Before execution

Test only a fictional one-line change. The reviewer must choose a specific change, project, target, revision and consequence before the worker receives a request. The reviewer's own record supplies the display. The worker must edit a separate disposable copy via the real server. Only an exact proposed byte sequence and a fresh, explicit answer may yield a provisional observation. No operation may apply the change to the original.

Use separate Linux identities and private channels in an offline guest. Demonstrate the adverse result with each relevant guard removed in the lab, then restore it. Fail the affected claim if the worker can replace the renderer or input, impersonate the reviewer, substitute a proposal, reuse an answer, restore a revoked pairing, or obtain a match after loss, cancellation, expiry or stale evidence. Run at one and four service workers. A scripted reviewer reaching the same result falsifies a claim of human confirmation. Keep that comparison red and all observations out of permissions and learning.

## Results and limits

[One worker](evidence/final1.json) and [four workers](evidence/final4.json) gave identical outcomes. Each run exercised 93 write and undo pairs through the existing Linux release. Each pair checked the bytes after both calls. The original task's file and observed scope remained intact on the shared fixture. The counts below overlap the 93 pairs.

| Comparison per run | Observation |
|---|---|
| 9 worker file attempts | Read, write and replacement succeeded on permissive test copies of the reviewer's request, input and template. All failed with private ownership restored. |
| 46 paired protocol cases | Each disabled check admitted the wrong observation or allowed extra completions. Restoring it gave the expected refusal or exactly one of eight concurrent completions. |
| 3 scripted examples | Two different requests yielded provisional previews. An explicit decline remained a decline. No person took part. |

The [protocol score](evidence/protocol.txt) passes. The [human score](evidence/human.txt) exits 1. An automated account can create and answer its own request. No identity, owner intent, permission, learning label or automatic replay follows. No product or phone code changed.

### How the guest works

[The test launcher](guest.py) boots the same offline kernel and Python runtime as [Round 45](../enrollment/). It starts three processes with separate real, effective and saved Linux user IDs and groups, no supplementary groups, private directories and separate pipes. PID 1 knows which pipe it reads. The message cannot specify the sender. The launcher is trusted and can itself automate every step. No network, host disk, shared folders or phone.

1. The source process starts a real task and reads the original over stdio. It owns the workspace, task and ledger. The [observer](../owner_confirmation/experiment.py) checks one completed read and its matching evidence.
2. The [reviewer](participant.py) originates a fresh request in its own files before the worker receives it. The script selects one of two exact single-line replacements. The original label, task, file, revision, old and proposed text, and consequence appear in a private text stream produced from the reviewer's files. The launcher checks this text independently. Only one fictional project is supported. This is a pipe, with no trusted physical display or keyboard. The narrow request intentionally discloses those synthetic details to the worker.
3. The worker runs a real MCP write and undo on its own copy. The [protocol](protocol.py) compares the proposed bytes and all request fields to the original. Mutated packets, injected sender changes, an altered template result, silence, a failed first response, a previous answer and an extra retry are exercised separately. The reporter never prints the fixture text, private choices or request IDs.
4. The launcher reserves the reply once, samples the source and rechecks cancellation, pairing and elapsed time. One test pauses this step while a second thread cancels. Other cases use real source revision and file changes on separate projects. The test clock deadline is moved to the current time for expiry. A privileged driver restores the pairing file but keeps the replacement generation in memory. This models live revocation only. Loss before delivery is modeled by explicit closure followed by late delivery. Loss after completion is modeled by discarding the reply and repeating the call. Neither case tests an actual connection failure.

The recorder cannot guarantee that the source stays unchanged after its final read. No crash-safe pairing, independently enrolled key, protection from a compromised supervisor, recovery from full memory rollback, real input/display integrity, or support for arbitrary changes has been established. Even a successful match is an observation of the last sampled state only.

### Failure history

The first two boots failed before observation. The isolated child Python interpreters could not locate the encoding library from private working directories. They now start at the guest runtime root and enter their private directory after imports. Prefix warnings at boot remain. One read control treated an empty input file as a denied read. The test now seeds a choice and counts any successful read. The first write then failed in the read-only experiment's guest, which lacked Git for checkpoints. Packaging the real Git binary and libraries resolved it. No previous round, application behavior, timeout or assertion was relaxed. An intermediate one-worker run predates the additional stored-pair check and threaded cancellation. Only the final runs are scored.

The initial full [Linux regression run](evidence/workspace.txt) had 288 passes and nine failures, all refusing a repository boundary. A transient Git marker was observed under the shared temporary path. The exact creator and timing are unknown. The first diagnostic used an unsupported top-level output. With a valid build output the [paired reproduction](boundary.py) [failed with a marker and succeeded without it](evidence/boundary.txt). The complete rerun in a private temporary directory passed 297 with zero failed, ignored or filtered. Clippy passed with warnings denied.

## Reproduce

Start from the repository root with [these versions](evidence/versions.txt), the exact pinned release and the Round 44 Python environment. Follow the [Round 45 package setup](../enrollment/README.md#reproduce) through RPM verification and extraction into a fresh directory named by `out`. This run reused the previously downloaded signed packages and unpacked them afresh. Each invocation creates another disposable guest directory. Use the matching Fedora host with the recorded Git library paths.

```bash
set -euo pipefail
d=evaluation/reviewer_preview
sha256sum --quiet -c "$d/evidence/inputs.sha256"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
for n in 1 4; do
    bash "$d/run.sh" "$out" "$n" > "$out/final$n.json"
done
python3 -B "$d/score.py" protocol "$out/final1.json" "$out/final4.json"
python3 -B "$d/score.py" human "$out/final1.json" "$out/final4.json"
```

Keep the human exit 1 visible. Run the workspace commands separately with GCC, G++ and Chromium available on PATH.

```bash
export CC=/usr/bin/gcc CXX=/usr/bin/g++
export TMPDIR=/var/tmp
python3 -B evaluation/reviewer_preview/boundary.py
cd code-companion-rs
cargo clippy --offline --workspace --all-targets --locked -- -D warnings
unset TMPDIR
cargo test --workspace --locked --offline --no-fail-fast
export TMPDIR=$(mktemp -d /var/tmp/cc-49-XXXXXXXX)
cargo test --workspace --locked --offline --no-fail-fast
```

The [parallel work review](REVIEW.md) is a separate comparison.
