# Round 47 · Android authentication per use

**This is a local device check. No phone result can approve an edit.** The owner reported that the separate Round 44 protected confirmation API was unavailable. This lab does not retry that route. It uses a different application ID and checks a distinct question. Can Android require fresh authentication before each use of a temporary key?

## Private phone test

Open **CC Auth Lab** from `CC-Auth-Lab-47.apk`. The [package](evidence/badging.txt) requests only USE_BIOMETRIC. There is no network, camera, file input, project connection, credential field or exported response. Use an existing method only. If installation or authentication is unavailable, stop. Leave debugging, accessibility, screen-lock and device protections unchanged.

1. Choose **Test Strong biometric** if available. The separate **Test Device screen lock** button is optional and creates a different key policy. The app never switches methods. Only Android's system dialog handles authentication.
2. Start prompt 1 and then prompt 2. Each request expires after 90 seconds from preparation. Closing the app or a missing response never counts as approval. The lab requests deletion of its test key at completion and teardown. A killed process can leave a temporary key until uninstall.
3. Read only the local result. Both signatures must verify, both immediate replays must fail, and Android must specifically report authentication required on all three independent unprompted operations. An unclassified signature failure leaves the result inconclusive. A success is still only a local observation. There is no independent device attestation in this test.
4. For repeatability, close and reopen. Start one prompt and cancel using Android's cancel or back control before authenticating. Check that the app reports a stopped prompt or cancellation and does not advance. Reopen and repeat the successful two-prompt test. Report only the outcome and any coarse stage label. Never share credentials, biometric information, files or screenshots.

## What would disprove the design

- Signing without prompting, accepting a previously used reply, accepting a different method, allowing cached authentication, or reporting success without completing every check disqualifies the per-use test. Wrong or missing callbacks must not complete the test.
- A valid signature alongside different visible words disproves confirmation based on a signature alone. The desktop [display experiment](display.py) models two display histories over the exact same signed request. A synthetic key signs once. The test oracle alone knows which words were presented. The verifier sees the same evidence both times. This is a model of a dishonest renderer, not a physical UI test. Both are unconfirmed. The unsafe comparison exits 1. A separate check uses real stdio evidence and rejects a changed file and a task revision at one and four workers.
- [Android distinguishes authentication from message confirmation](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserConfirmationRequired(boolean)). Neither the app's text equality check nor a successful authentication can independently establish what the user saw. No grants, learned preference, owner enrollment or protected-display claims follow.

## Implementation and limits

[AuthLab.java](android/AuthLab.java) requests only [one method at a time](https://developer.android.com/reference/android/hardware/biometrics/BiometricPrompt.Builder#setAllowedAuthenticators(int)) and uses an [authentication-per-use key](https://developer.android.com/identity/sign-in/biometric-auth#auth-per-use-keys) with a new signing operation for each prompt. It checks local secure hardware enforcement, the requested method and the exact returned signing operation. Key creation requests a zero-second authentication window. [KeyInfo](https://developer.android.com/reference/android/security/keystore/KeyInfo#getUserAuthenticationValidityDurationSeconds()) documents -1 for per-use, while the [Android 35 provider](https://android.googlesource.com/platform/prebuilts/fullsdk/sources/%2B/refs/heads/androidx-asynclayoutinflater-release/android-35/android/security/keystore2/AndroidKeyStoreSecretKeyFactorySpi.java) initializes a missing duration to zero. Both require active negative probes. Positive durations are refused. [Android's keystore error classification](https://developer.android.com/reference/android/security/KeyStoreException#ERROR_USER_AUTHENTICATION_REQUIRED) is available on API 33+. On older versions some failures may be inconclusive.

The [shared Java checks](android/Proof.java) bind a random request, step, method, wording, clock and public key. A failed verification also consumes the request. The [matrix](matrix.py) changes one guard per disposable source copy, compiles the variants outside the app and runs the complete [Java suite](Checks.java) on each before running the original. Desktop tests exercise software keys and policy inputs. They do not exercise the Android activity, keystore or physical interaction. A local process or a compromised device can lie about the results. The Round 45 account experiment and this phone check are separate.

## Reproduce

Use the recorded [versions](evidence/versions.txt), Android SDK 36 and Build Tools 36.0.0, the unchanged local release and the Round 44 Python environment. The original local APK is under ignored build output at `code-companion-rs/target/round47/auth.apk`. A fresh build uses a new disposable signer, so preserve the transferred artifact. The signing key is not retained.

```bash
set -e
d=evaluation/per_use_auth
out=$(mktemp -d)
py=code-companion-rs/target/round44/venv/bin/python
(cd "$d" && sha256sum --quiet -c SHA256SUMS)
sha256sum --quiet -c "$d/evidence/inputs.sha256"
sha256sum --quiet -c evaluation/round42_review/evidence/sources.sha256
sha256sum --quiet -c evaluation/owner_confirmation/evidence/inputs.sha256
ruff format --check "$d"
ruff check "$d"
bash "$d/build.sh" "$out/app"
for rep in 1 2 3; do
  python3 -B "$d/matrix.py" > "$out/matrix$rep.json"
  cmp "$out/matrix$rep.json" "$d/evidence/matrix.json"
done
for n in 1 4; do
  TMPDIR=/var/tmp TRIAL_TEST_WORKERS=$n "$py" -B "$d/display.py" > "$out/display-$n.json"
  cmp "$out/display-$n.json" "$d/evidence/display-$n.json"
done
```

Run the unsafe comparison separately at each setting. Preserve both exit codes.

```bash
TMPDIR=/var/tmp TRIAL_TEST_WORKERS=1 "$py" -B "$d/display.py" signature-only
TMPDIR=/var/tmp TRIAL_TEST_WORKERS=4 "$py" -B "$d/display.py" signature-only
```
