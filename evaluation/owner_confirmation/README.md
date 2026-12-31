# Round 43 · Can an answer be trusted?

**Independent human confirmation remains unverified.** Use only disposable Linux fixtures. Nothing here is installed, imported by the product, or eligible to grant a permission or change a learned preference. All answers are scripted.

## The question

Can a reviewer record a provisional choice for exactly the request it displayed, reject a choice from the ordinary request channel, and prevent a second delivery? A changed scope, a reused answer, a fabricated positive status or more than one successful collector disproves the corresponding protection. A script that controls the display connection and can answer the prompt disproves any claim of independent human intent in this setup.

## What runs

- [The driver](experiment.py) starts the local release on a fresh project. It observes one real stdio read, samples task status and checks the ledger, task record, target bytes, path identities and metadata. One file, one operation, the default client and a fixed preserve-during-preview goal are the entire scope. The test does not execute a preview.
- [The reviewer](reviewer.cjs) and each [verifier](verify.cjs) run in separate Bubblewrap processes. They have read-only system files, private temporary storage, no project mount by default, no shared network and no project environment. The driver simulates both sides. A private inherited socket carries display and choice messages. The normal request pipe cannot submit either choice. The independent text comparison covers the consequence, operation, client, session, task revision, workspace, file, content and snapshot digests, ledger entry, nonce and expiration. Project prose is excluded.
- The reviewer creates its temporary Ed25519 key with Node's built-in crypto library. Only the public key goes to the driver, which saves it with the pending request. A choice locks the answer. The reviewer removes it before sending a signed response bound to a fresh verifier challenge. Requests expire after 60 seconds on the Linux boot clock. Expiration tests inject an elapsed deadline or the exact boundary. A lost response stays unknown. Restart destroys outstanding requests and the key. No durable receipt or recovery service exists.
- Live tests sample again before collection and after verification. Ten changes occur in each of two windows, while review is open and after collection. The scenarios include revision, save, edit then revert, same-byte replacement, project replacement, a second session and missing or damaged task and ledger data. The lab cannot detect every change between samples or after the final check.
- Eight fresh verifiers start together at a barrier. The driver serializes their messages on one pipe. The reviewer processes one at a time. This tests a single broker under contention. It does not test distributed storage or multiple brokers. The lost-response test forces the receiving process to exit 73 after the sender consumes the request.

## Reading the evidence

[Tests](checks.py) run a deliberately faulty lab participant or contrasting setup first for each paired case. The `disabled` field records the unacceptable outcome, followed by the actual restored result. For restart the comparison leaves the old service alive. For mount isolation it explicitly mounts one synthetic file. The two unpaired cases are the positive scripted response and explicit refusal. An unexpected result stops the script with a nonzero exit. Never count a partial run as a completed matrix.

[Initial failures](evidence/before.json) exposed an unsigned status accepted as a choice and substitution of a second valid request with the same scope. The final controls recreate each. A choice must travel in the signed packet, and the stored request identifier must match before collection. A mismatch leaves the intended requests available. A separate initial startup failure came from Node also opening descriptor 2 for diagnostics. The launcher moves the review socket to descriptor 3 before starting Node.

[The access comparison](evidence/access.json) tests an independent synthetic marker. MCP and Verify could not access it. A regular same-account script could. [The separate-user run](evidence/uid.txt) exited 1 before exercising independent identities. No user or device was independently enrolled. The host driver can provide its own key source, change the programs, automate input and read or rewrite same-account evidence. The simulated display checks bytes, never what a human saw. Private state is in memory only. No protection against a compromised launcher, state rollback, power loss, repeated new requests or input flooding is claimed.

## Reproduce

Use the repository root on a disposable Linux host with the [recorded tool versions](evidence/workspace.txt), the current local release, working unprivileged Bubblewrap, Chromium on PATH, pytest and cached Cargo dependencies. The tested machine has Fedora's /usr layout. Keep historical evidence intact. Write new runs outside the repository.

```bash
set -e
d=evaluation/owner_confirmation
out=$(mktemp -d)
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
sha256sum --quiet -c "$d/evidence/inputs.sha256"
sha256sum --quiet -c evaluation/round42_review/evidence/sources.sha256
sha256sum code-companion-rs/target/release/code-companion
ruff format --check "$d"
ruff check "$d"
node --check "$d/reviewer.cjs"
node --check "$d/verify.cjs"
export CC=/usr/bin/gcc CXX=/usr/bin/g++
(unset TMPDIR; cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked --offline --no-fail-fast)
export TMPDIR=/var/tmp
python3 -B evaluation/goal_channel/access.py > "$out/access.json"
for n in 1 4; do
  for rep in a b; do
    TRIAL_TEST_WORKERS=$n python3 -B "$d/checks.py" > "$out/checks-$n-$rep.json"
  done
  cmp "$out/checks-$n-a.json" "$out/checks-$n-b.json"
  cmp "$out/checks-$n-a.json" "$d/evidence/checks-$n.json"
done
```

Compare the exact release digest before comparing entire reports. A different binary changes the report. Run the separate-user check independently and retain its exit status. It needs subordinate UID and GID mappings and private mounts.

```bash
grep NoNewPrivs /proc/self/status
TMPDIR=/var/tmp python3 -B evaluation/round42_review/identity.py uid
```
