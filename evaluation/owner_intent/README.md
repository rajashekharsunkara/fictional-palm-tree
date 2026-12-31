# Round 48 · Can two answers establish intent?

## Before execution

A disposable Linux task supplies the current evidence. A scripted desktop and a scripted phone get the same locally defined alternatives, with no preselected answer and no other participant's selection. Each signs independently. Only a matching, fresh pair may yield a provisional observation. Require a separate pinned key for each role and check a synthetic per-use attestation against a disposable issuer. No file import, network, real phone, owner enrollment or saved answer.

Predictions to falsify

- A different signed answer on either side must stop the observation. Substitution, time-limited authentication, stale or cancelled requests and replay must also stop it. Remove each relevant check in a disposable comparison and demonstrate the difference.
- A single swapped button mapping should cause disagreement when the other selector represents the intended answer. Matching wrong answers on both surfaces, or misleading context that leaves the signed answer unchanged, may remain indistinguishable. Either is a failure for human confirmation. Zero permissions, learning, retries or execution regardless of result.
- Compare both synthetic methods, both intended choices and all combinations of swapped mappings. Recheck the real task during completion. Run with one and four service workers. Never log task data, keys, signatures or private choices.

## Result

**Human confirmation failed.** The [final driver](run.sh) completed both worker counts and exited 1. [Results](evidence/result.txt) distinguish a reproduced experiment from a passing capability. No UI, permission or learning change ships. The [physical phone results](../../PROJECT_RECORD.md#round-47-phone-follow-up) belong to Round 47 alone.

| [Rendered cases](evidence/rendered-1.json) per worker count | Count | Result |
|---|---:|---|
| Original choices and consequences | 4 | Unverified match |
| One side swapped what its buttons return | 8 | Rejected on disagreement |
| Both sides swapped what their buttons return | 4 | Misleading match |
| Different consequence shown on one or both sides and accurately restated | 12 | Rejected on consequence |
| Different consequence shown and the button falsely returned the expected value | 12 | Misleading match |

These are deliberate counterexamples. Their proportions say nothing about real-world frequency. In particular, **one faulty surface** can misreport what happened there. Agreement with an honest surface cannot certify what appeared on the other one. This also does not show that an honest person would miss contradictory text.

[Two isolated Chromium contexts](screens.cjs) used offline fixture pages at desktop and narrow widths. Neither used the owner's browser. Each scripted click used the exact accessible button label. A second click selected the consequence read from the page. The script checked the returned indices. [The harness](rendered.py) supplied only those synthetic selections to the signers. No live task content reached the browser. Forty results cover 20 pairs of views evaluated under both synthetic method labels. These are scripted clicks with no hardware, pixel validation or actual user. Twenty rejection cases also yielded a match when the corresponding guard was removed, then were refused with the guard restored. See the [four-worker repeat](evidence/rendered-4.json).

## What the verifier measured

- [Review](review.py) binds a real read-only task snapshot, the alternatives, consequences, role, both pinned keys, method, challenge and expiry to the signed messages. It reserves each attempt before validation. A failed response burns the request. Matching answers for either choice produce only `unverified-match`. There is no interface to authorize, persist or train on them. A reviewer can be simulated entirely.
- The first [one-worker](evidence/run-1.json) and [four-worker](evidence/run-4.json) comparisons used 104 paired controls and the original selection alone. The two [initial](evidence/claim-1.txt) [claims](evidence/claim-4.txt) failed. A same-name helper import from an older lab first prevented startup. Explicit helper resolution fixed it before counting cases. These early outputs predate the additional consequence field. Only the final sources are included.
- [Final matrix](matrix.py) has 54 paired cases per method including the signed consequence and its alteration after signing. Each removes exactly one check in a fresh in-memory copy, requires the adverse outcome, then exercises the intact verifier. The [one](evidence/matrix-1.json) and [four](evidence/matrix-4.json) worker results agree. The eight-way race yields eight matches with reservation removed and one with it restored. Other cases cover wrong key, purpose, boot state, application and method, shifted scope fields, real file and revision changes, revocation, root withdrawal, cancellation, expiry, lost answers and failed attempts. Paused cases run after signature checks. The software controls the test clock boundary by setting the deadline, without waiting for real expiry.
- The separate 20 modeled display cases deliberately hold the reported consequence fixed. They cover 16 button mappings plus two pairs of alternative text descriptions on identical evidence. Each pair shares a single verification. Four double swaps and two changed descriptions were indistinguishable. This [claim](evidence/matrix-1.txt) and the [rendered claim](evidence/rendered-1.txt) both exit 1. Do not combine the modeled cases, rendered cases, control pairs or repeats into a single pass count.

## Trust limits

One trusted test process generates both key pairs, pins them before processing answers and issues a synthetic certificate under an ephemeral issuer. This assumes a correct initial pairing. No one independently enrolled a device. The narrow fixture profile uses [Android attestation fields](https://source.android.com/docs/security/features/keystore/attestation) with one hardware method and refuses any [authentication timeout](https://source.android.com/docs/security/features/keystore/features), including an explicit zero. It accepts only the lab's fictional app and schema. Real devices can include additional fields. This does not establish that Android will issue such a certificate. A real enrollment challenge belongs at key creation, with a separate fresh challenge for every later use. A real deployment also needs independent trust anchors and [current revocation checks](https://developer.android.com/privacy-and-security/security-key-attestation). The Round 44 protected-confirmation requirement is unchanged.

The last task read, certificate lookup, and host or phone state are separate observations. No atomic guarantee spans them. The same process controls the two test accounts' stand-ins, clocks and rendering faults. Process rollback, compromised enrollment, a trusted physical display and long-lived owner identity remain outside this evidence. Do not repeat prompts on the tested phone to try to establish them.

## Reproduce

Use Linux with the existing release and [Round 44 environment](../protected_confirmation/README.md), Node with Playwright and a compatible Chromium with its normal isolation enabled. [Versions and binary](evidence/versions.txt), [input hashes](evidence/inputs.sha256) and [workspace output](evidence/workspace.txt) are local evidence. From the repository root with NODE_PATH and LAB_CHROME set to the Playwright parent directory and Chromium executable respectively, run

```sh
sha256sum --quiet -c evaluation/owner_intent/evidence/inputs.sha256
sha256sum --quiet -c evaluation/owner_confirmation/evidence/inputs.sha256
(cd evaluation/owner_intent && sha256sum --quiet -c SHA256SUMS)
ruff check evaluation/owner_intent
ruff format --check evaluation/owner_intent
node --check evaluation/owner_intent/screens.cjs
bash -n evaluation/owner_intent/run.sh
bash evaluation/owner_intent/run.sh "$(mktemp -d)/results"
```

Expect the complete [summary](evidence/result.txt) and exit 1. An incomplete run or a different error does not reproduce the finding. Separately, in code-companion-rs with GCC, G++ and Chromium available, run

```sh
cargo clippy --offline --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --offline --no-fail-fast
```
