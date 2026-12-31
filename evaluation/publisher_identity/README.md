# Round 56 · Supervised Linux recovery

Stage 1 is open. This is a disposable Linux experiment using the [Round 54 binaries](evidence/binaries.sha256) and [prior guest helpers](../recovery_witness/guest.py). The checkout application has no dependency on this lab. Do not install the candidate.

## Claims and limits

Before running, we required refusal for an unrelated process under the server account, a child using its connection, a dead publisher with a replacement already registered, a different enrolled root and an unknown root. We required two working projects, real write and undo, and no false interruption when the original lock is held elsewhere. The negative controls must actually publish or misclassify with the relevant guard off. A missing effect, missing report, timeout or changed outcome invalidates the comparison. Complete restoration of all evidence must remain visible as a separate blocker.

[PID 1](guest.py) launches a fixed shell waiting for a release line on standard input. A separate guest supervisor opens a pidfd before releasing that process to exec the fixed Rust server. Only PID 1 can register a process over the private socket. The server inherits neither control channel. The [supervisor](authority.py) checks the live process and its assigned root, and samples the original held session lock using the process file descriptors and kernel lock information. A single UID 1 witness serializes each transaction. It checks the UID 2 connector and each received fragment's kernel credentials. The supervisor rechecks before replacement of the durable head. Two independently provisioned directories have separate enrollment pins and stores. The guest has no network, persistent disk or shared host files. UID 3 is an independent scripted worker.

- The sibling and wrong-root probes use the real witness protocol. The inherited case switches to a child partway through the request. The stale probe dies after preparation, before the recheck. Another server identity registers before release. Check the heads themselves for effects even when the client is dead.
- Two actual Rust stdio MCP servers submit writes before waiting for either result. Undo on one leaves the other's bytes and head intact. The witness serializes publication. This does not measure throughput.
- The live undo uses a fresh process after a write, with a kernel-confirmed checkpoint lock waiter. A peer starts while a regular unlocked replacement is present. With monitoring off it marks the held operation incomplete. The owner changes bytes but reports an error. With monitoring on the peer cannot mutate, status remains in progress, and restoring the exact lock lets the original undo complete. Restoration is manual in the fixture.
- The unchanged crash cases cover preparation and commit of reservation and settlement, missing acknowledgements, independent saves, restart without replay, local rollback and total rollback. The full restore **admits an edit** even here. Independent freshness remains unsolved.
- The monitor samples state. It cannot guarantee atomicity with local writes, the interval after its last observation, or identity before first observation. No protection claim against a compromised supervisor, altered running process, simultaneous loss of every reference, stalled connections or replacement of the whole machine. No supervisor restart with surviving servers, numeric PID reuse stress, other OS, real human decision, production deployment or combined Round 55 build was tested. The old 501-publication series and other unchanged Round 54 checks retain their original results only.

## Reproduce

Use the [Round 54 setup and build](../recovery_witness/README.md#reproduce) in fresh private scratch space on an isolated test host. Use the verified Fedora packages, guest Python runtime, Linux kernel and comparison builds. This run reused the exact prior build. A new build path can change binary hashes. Record a separate new manifest for such a build and do not overwrite this evidence. Use disk-backed space for the guest images. Keep the lab directory in `$out/lab`. Run from the repository root.

```bash
d=evaluation/publisher_identity
lab=$(cat "$out/lab")
sha256sum --quiet -c "$d/evidence/inputs.sha256"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
(cd "$lab/code-companion-rs" && sha256sum --quiet -c "$OLDPWD/$d/evidence/candidate.sha256")
ruff check "$d"
ruff format --check "$d"
for tag in final repeat; do
    for n in 1 4; do
        bash "$d/run.sh" "$out" "$n" "$lab" > "$out/$tag$n.json"
    done
done
python3 -B "$d/score.py" guest "$out"
```

Record each command's exit separately. With no host service at the guest socket, run the following from the checkout with the original offline toolchain and browser on PATH.

```bash
(cd "$lab/code-companion-rs" && XDG_CONFIG_HOME="$out/xdg" cargo test --locked --offline --workspace --no-fail-fast) > "$out/workspace.log" 2>&1
grep -E '^(test result:|test .*FAILED$|error: test failed,)' "$out/workspace.log" > "$out/workspace.txt"
python3 -B "$d/score.py" controls "$out"
python3 -B "$d/score.py" readiness "$out"
```

The [summary](evidence/workspace.txt) has the same failed names as Round 54. Host Cargo exit 101. No provisioned full Rust run. [Scores](evidence/score.txt) distinguish scoped evidence, adverse effects and readiness. Exit 2 means missing or changed observations. A score verifies this fixture matrix, not the provenance of external reports.

## Failed attempts

[Run inventory](evidence/runs.json) records source and console digests and reached checks. The first pause also matched the second root. Pilots 2 and 3 failed to initialize MCP because the isolated Python launch helper could not locate codecs. A fixed shell gate removed that dependency. Pilot 4 remembered the temporarily renamed path as another required identity. The final monitor retains the original and rejects disagreement without adding that name. Pilot 5 ran out of temporary storage before boot. An initial host Rust attempt exited 101 without a usable log during that quota incident. Moving images to private disk storage allowed fresh complete runs. No deadline was raised. Raw guest logs and build trees stay local.
