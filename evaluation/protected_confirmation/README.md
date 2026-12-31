# Round 44 · Can we show that a person chose this answer?

**No physical phone has been tested.** This lab evaluates a narrowly worded approval or refusal. It cannot establish who held the phone, whether they understood, or whether the project on the computer was trustworthy. Neither answer runs an operation. A dismissal, cancellation, unsupported device or missing response supplies no preference.

## What would count

1. A trusted verifier records the exact project, revision, choice options and a fresh, expiring request before displaying anything. The worker must have no control over enrollment, the verifier, the history source or the display.
2. A previously identified person's device presents the decision on a protected screen. The signed human-readable text must itself state the choice, target and consequences. A hidden digest can bind a request but cannot prove that someone reviewed its contents. See [Android Protected Confirmation](https://developer.android.com/privacy-and-security/security-android-protected-confirmation) and the [Android message format](https://android.googlesource.com/platform/hardware/interfaces/%2B/refs/heads/master/confirmationui/aidl/android/hardware/confirmationui/IConfirmationResultCallback.aidl).
3. The verifier independently checks the signing key, hardware enforcement, application, original challenge, exact text, expiry and current evidence. Consume once. The person must be able to refuse or stop just as easily as to approve. Require a separate enrollment ceremony and test recovery and revocation before linking the device to an owner. See [NIST on authenticator binding and intent](https://pages.nist.gov/800-63-4/sp800-63b.html).
4. Require physical tests where the legitimate user succeeds and scripts, a second phone, a replacement app and a worker with the complete request fail. Keep the evidence provisional if the independent boundary is missing. No claim about attention, comprehension or freedom from coercion follows from a signature.

## Hands-on test

Use only a disposable project and a phone you control. The app is an experimental local build. No access to your real code, passwords, USB debugging or accessibility changes are needed. Do not bypass device policies or disable protections to run this test.

1. The local build is in `code-companion-rs/target/round44/review.apk`. Check it against the [recorded digest and signer](evidence/build.txt) on a trusted machine. Install only if you trust the build. Open **CC Review Lab**. If the app reports Protected Confirmation unavailable, stop there. A supported Android version alone is insufficient. [Android documents availability limits](https://developer.android.com/reference/android/security/ConfirmationPrompt).
2. In a terminal you control, from the repository root run `bash evaluation/protected_confirmation/review.sh`. This starts a synthetic Linux task with one real observed file read. It prints a public 32-character request and two possible statements. The 10-minute window includes manual transfer. For a meaningful independent test the verifier and trusted build must be on a machine outside the worker's control. Running from this same writable checkout is a compatibility exercise only.
3. Enter the public request on the phone. Type the full temporary public-key fingerprint shown by the phone into the verifier **before** selecting a choice. Never take it from a project, a response file or another agent. This is manual pairing for one experiment. It is intentionally cumbersome and cannot establish a durable owner identity.
4. Choose preserve or refusal. Check the entire protected statement against the computer, including the request prefix. If anything differs or the statement is unclear, cancel. Never approve anything about a real project in this test. A protected refusal is an explicit choice. Simply dismissing the dialog does not constitute a signed refusal.
5. After confirmation, save the response locally, transfer privately to your verifier and enter the path there. Keep the response file, certificates, fingerprints and challenge out of chat, logs and the repository. The verifier fetches Google's public trust data without uploading the response. Delete the private transfer copies when done. Close or uninstall the lab app to remove remaining test state. Rebuilds use fresh package signers.
6. For the next round record only coarse results. Test both signed choices in separate sessions, a dismissed prompt, an expired session, a replay, a different device and a replaced build. If a required check fails, keep that case open. Never retry the action automatically. Do not ask a user to share raw attestation data.

## What the code tests

- [Browser counterexample](evidence/browser.json). New Chromium context, intercepted localhost page, virtual test authenticator, no existing credentials or external service. It produced a valid signature and both flags without a human. This is specified [WebAuthn automation behavior](https://www.w3.org/TR/webauthn-3/#sctn-automation). It refutes treating the flags alone as proof when the worker controls enrollment. It says nothing about impersonating a previously pinned physical key.
- [Android app](android/Review.java). API 28 or later with actual protected prompt support. Generates an EC signing key per request with confirmation required. Rejects an unexpected successful signature before prompting. A failed preliminary signing attempt alone establishes nothing. On confirmation it signs the returned bytes, deletes the key and offers local export. No network permission, no project input, no automatic transfer. A killed app can leave a temporary key until uninstall. The system file picker may offer cloud destinations. Use private local storage.
- [Verifier](verifier.py). OpenSSL validates the certificate path against Google's HTTPS roots. Check serials against the current status feed, require a single attestation extension on the verified leaf and strict provisioning placement. Check hardware security levels, hardware-enforced confirmation tag 508, signing-only purpose, generated origin, locked verified boot, exact app identity, trusted build signer, one-time key fingerprint and fresh challenge. Check the raw P-256 signature and exact locally generated CBOR for either choice. See [Google's chain guidance](https://developer.android.com/privacy-and-security/security-key-attestation) and the [authorization schema](https://source.android.com/docs/security/features/keystore/attestation).
- This is a strict experimental subset. Unfamiliar chains, extra CBOR fields and some legitimate devices may fail. Trust in the host clock, HTTPS roots, application and key pairing is assumed. No patch-level policy, protected workstation launcher, long-term enrollment, authenticated device owner, durable anti-rollback service or general change preview. The protected prompt covers one fictional decision. It never displays the underlying file or proves anyone reviewed a diff. Live checks sample two points and do not lock the file.
- [Synthetic controls](checks.py) deliberately use a generated issuer in the test only. Compare a disabled protection to restored behavior, including runtime competition, both choices and live project changes. [Public trust check](evidence/public.json) rejects that issuer. No credentials, private keys or device responses enter the evidence. A positive synthetic result cannot establish a phone interaction.

## Reproduce

Run on Linux with the Round 43 release and [input hashes](evidence/inputs.sha256), Android SDK 36, build tools 36.0.0, a JDK with compiler and jar modules, Python 3.12 and uv. The local APK and environment are ignored build outputs. Preserve the original APK and signer as a pair. A clean build uses a new ephemeral signer. Use a fresh checkout with the recorded local sources and a new build directory when rebuilding.

```bash
set -e
d=evaluation/protected_confirmation
b=code-companion-rs/target/round44
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
sha256sum --quiet -c "$d/evidence/inputs.sha256"
sha256sum --quiet -c evaluation/round42_review/evidence/sources.sha256
sha256sum --quiet -c evaluation/owner_confirmation/evidence/inputs.sha256
bash "$d/build.sh" "$b"
uv venv --python 3.12 "$b/venv"
uv pip install --python "$b/venv/bin/python" -r "$d/requirements.txt"
export TMPDIR=/var/tmp
out=$(mktemp -d)
for n in 1 4; do
  for rep in a b; do
    TRIAL_TEST_WORKERS=$n "$b/venv/bin/python" -B "$d/checks.py" > "$out/phone-$n-$rep.json"
  done
  cmp "$out/phone-$n-a.json" "$out/phone-$n-b.json"
  cmp "$out/phone-$n-a.json" "$d/evidence/phone-$n.json"
  TRIAL_TEST_WORKERS=$n python3 -B evaluation/owner_confirmation/checks.py > "$out/prior-$n.json"
  cmp "$out/prior-$n.json" "evaluation/owner_confirmation/evidence/checks-$n.json"
done
"$b/venv/bin/python" -B "$d/public_check.py"
ruff format --check "$d"
ruff check "$d"
node --check "$d/browser.cjs"
# Set NODE_PATH to Playwright's parent directory and LAB_CHROME to Chromium.
node "$d/browser.cjs"
(unset TMPDIR; cd code-companion-rs && cargo clippy --offline --workspace --all-targets --locked -- -D warnings && cargo test --offline --workspace --locked --no-fail-fast)
```

Run `TMPDIR=/var/tmp python3 -B evaluation/round42_review/identity.py uid` separately. Retain the [nonzero exit](evidence/uid.txt) when the host does not permit independent identities. The Android route does not remove that limitation.
