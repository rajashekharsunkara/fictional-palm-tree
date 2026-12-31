# Round 45 · Separate Linux accounts and one-use phone pairing

**Development evidence only.** Neither a human nor a physical phone took part. No project code or permissions changed. Use the unchanged [Round 44 physical test](../protected_confirmation/README.md#hands-on-test) for actual device evidence. A phone model alone does not establish support. Keep credentials, fingerprints, transfer details and response files private.

## Question and falsification

Can a worker with the full test request, response and a second valid test key replace the paired key, take over the endpoint, change verifier state or replay a choice? A matching response from the wrong account, acceptance of an old answer or a successful unauthorized write is a failure. No automated answer establishes an owner preference.

The host [could not map subordinate users](evidence/host-uid.txt). In a separate experiment an offline QEMU guest booted the local Linux kernel with a purpose-built in-memory filesystem. No network card, disk, shared folder, host credentials or USB passthrough. The isolated guest uses three distinct kernel user IDs for the broker, reviewer and workspace worker. The privileged test coordinator creates roles, injects faults and rewinds test data. It is trusted. Nothing creates accounts on the host.

## What ran

- [Guest driver](guest.py) runs the unchanged release under the workspace identity, reads one disposable file over stdio and revises the task. The original [identity exercise](../round42_review/identity.py) uses those captured snapshots. It produced 19 outcomes including 17 disabled checks. An automated reviewer still answered. The guest directly invokes the exercise after establishing real identities. The host mapping helper itself remains blocked.
- [Pairing experiment](registry.py) tests the protocol separately on synthetic fixtures. Two different key pairs are independently validated against one disposable issuer with the Round 44 verifier. Each knows the same challenge. A new broker process serves each exchange. Kernel peer identity controls pairing, revocation and delivery. The final update checks the paired key, unspent status and deadline after verification. A second connection revokes the request during the paused verification case. No pending slot is reopened for re-pairing.
- [Before](evidence/before.json), rewinding just the broker left a separate reviewer record which blocked a duplicate. Rewinding **both** restored a previously usable reply. This remains a failing comparison. An ordinary worker could not perform the rollback. The privileged harness deliberately supplied it.
- [Live request](live_request.py) creates its own random request in a reviewer process. There is no API to load a request from disk. The session consumes the request before returning a reservation. The test driver requires this reservation before proceeding. The driver also tests a lost reservation, cancellation, simultaneous rewind and SIGKILL followed by a new reviewer. A restarted process has no matching request. A forked worker could use an inherited connection until the test closed copies on fork. This protection applies only to this simulated flow. It does not cover restoring process memory, compromising the launcher or controlling the reviewer account.
- The fresh-session gate is enforced by a cooperating test coordinator. The underlying database service alone remains vulnerable to a privileged rewind. Test files are in guest memory. A process restart provides no proof of power-loss durability. The live task and synthetic pairing exercises are separate. There is no durable owner binding, production enrollment endpoint, independent host trust, actual protected screen or general application authorization.
- Read, write and replacement probes on disposable private copies compare permissive and protected modes. The actual databases and three guest source files were also checked for worker write access. Readability of installed source code is expected. No claim of resistance to an administrator or complete launcher replacement follows.

## Reproduce

Use [matching versions](evidence/versions.txt), a trusted Fedora 45 host with a readable matching kernel, the unchanged Round 44 Python 3.12 environment and the recorded local Linux release. The offline guest is for these public fixtures only. The package hashes identify the exact run. If the package repository changes, document any new versions separately.

```bash
set -euo pipefail
d=evaluation/enrollment
out=$(mktemp -d)
mkdir "$out/pkg" "$out/vm"
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
sha256sum --quiet -c "$d/evidence/inputs.sha256"
sha256sum --quiet -c evaluation/round42_review/evidence/sources.sha256
dnf --setopt=logdir="$out" --setopt=cachedir="$out/cache" --repo=fedora --repo=updates download --resolve --destdir="$out/pkg" qemu-system-x86-core seabios-bin
(cd "$out" && rpmkeys --checksig pkg/*.rpm)
(cd "$out" && sha256sum --quiet -c "$OLDPWD/$d/evidence/rpms.sha256")
(cd "$out/vm" && for p in ../pkg/*.rpm; do rpm2cpio "$p" | cpio --quiet -idm --no-absolute-filenames; done)
ruff format --check "$d"
ruff check "$d"
for n in 1 4; do
  bash "$d/run.sh" "$out" "$n" > "$out/live$n.json"
done
python3 "$d/score.py" guest "$out/live1.json" "$out/live4.json"
```

Run this comparison separately. It must remain visibly red while the stored state alone accepts a replay.

```bash
python3 "$d/score.py" database-only "$out/live1.json" "$out/live4.json"
```

The initial guest bootstrap failed to locate Python extension modules before mounting proc. The launcher explicitly supplies those paths. The runtime can still issue prefix warnings at boot. A later import collided with a previous lab named live. The current module has a distinct name. The first two-phone fixture used two same-name certificate issuers with no key identifiers, producing a certificate path failure. The final test uses one root and explicitly checks both independent keys before testing substitution. No certificate checks were removed.
