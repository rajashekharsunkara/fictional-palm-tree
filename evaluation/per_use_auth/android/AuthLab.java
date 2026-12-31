package org.codecompanion.authlab;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.ECGenParameterSpec;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.codecompanion.authlab.Proof.Method;
import static org.codecompanion.authlab.Proof.check;

/** No project, intent payload, network, user-entered credential or response export. */
public final class AuthLab extends Activity {
    private static final String STORE = "AndroidKeyStore";
    private final String alias = "cc-auth-lab-" + UUID.randomUUID();
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private LinearLayout panel;
    private Proof current;
    private CancellationSignal pending;
    private boolean stopped;
    private int passes;
    private int denied;
    private int uncertain;
    private KeyPair pair;

    private void text(String message, int size) {
        TextView view = new TextView(this);
        view.setText(message);
        view.setTextSize(size);
        view.setPadding(0, 18, 0, 18);
        panel.addView(view);
    }

    private void page(String title) {
        panel.removeAllViews();
        text("CC Auth Lab", 25);
        text(title, 19);
    }

    private void button(String label, Runnable action) {
        Button b = new Button(this);
        b.setAllCaps(false);
        b.setText(label);
        b.setFilterTouchesWhenObscured(true);
        b.setOnClickListener(v -> {
            if (!stopped && b.isAttachedToWindow()) action.run();
        });
        panel.addView(b);
    }

    private static int promptType(Method method) {
        return method == Method.BIOMETRIC ? BiometricManager.Authenticators.BIOMETRIC_STRONG
                : BiometricManager.Authenticators.DEVICE_CREDENTIAL;
    }

    private static int keyType(Method method) {
        return method == Method.BIOMETRIC ? KeyProperties.AUTH_BIOMETRIC_STRONG
                : KeyProperties.AUTH_DEVICE_CREDENTIAL;
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        int gap = (int)(22 * getResources().getDisplayMetrics().density);
        panel.setPadding(gap, gap * 3, gap, gap * 2);
        scroll.addView(panel);
        setContentView(scroll);
        page("Test your phone’s existing sign-in methods");
        text("Two separate Android prompts. No project access, approvals or network. "
                + "This app has no password fields. Cancel at any time.", 16);
        BiometricManager manager = getSystemService(BiometricManager.class);
        boolean available = false;
        for (Method m : Method.values()) {
            String name = m == Method.BIOMETRIC ? "Strong biometric" : "Device screen lock";
            int status = manager.canAuthenticate(promptType(m));
            if (status == BiometricManager.BIOMETRIC_SUCCESS) {
                available = true;
                button("Test " + name, () -> start(m));
            } else {
                text(name + " unavailable (" + status + ")", 16);
            }
        }
        if (!available) text("No compatible method available. Leave settings unchanged.", 16);
        button("Close", this::finish);
    }

    private void start(Method method) {
        page("Checking a temporary key…");
        work.execute(() -> {
            String failure = "Key creation unavailable";
            try {
                int requested = keyType(method);
                KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE);
                generator.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setUserAuthenticationRequired(true)
                        .setUserAuthenticationParameters(0, requested)
                        .build());
                pair = generator.generateKeyPair();
                failure = "Hardware key policy unverified";
                KeyInfo info = KeyFactory.getInstance("EC", STORE).getKeySpec(pair.getPrivate(), KeyInfo.class);
                int level = info.getSecurityLevel();
                Proof.policy(level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                                || level == KeyProperties.SECURITY_LEVEL_STRONGBOX,
                        info.isUserAuthenticationRequirementEnforcedBySecureHardware(),
                        info.isUserAuthenticationRequired(), info.getUserAuthenticationValidityDurationSeconds(),
                        requested, info.getUserAuthenticationType());
                failure = "Pre-prompt signature check failed";
                checkDenied();
                prepare(method, 1);
            } catch (Exception e) { stop(failure); }
        });
    }

    private static Signature operation(PrivateKey key) throws GeneralSecurityException {
        Signature sig = Signature.getInstance(Proof.ALGORITHM);
        sig.initSign(key);
        return sig;
    }

    // Never interpret a generic provider initialization failure as successful authentication.
    // A negative probe is meaningful only alongside two matching successful signed challenges.
    private void checkDenied() throws GeneralSecurityException {
        try {
            Signature probe = operation(pair.getPrivate());
            probe.update(new byte[32]);
            probe.sign();
        } catch (UserNotAuthenticatedException deniedByKey) {
            denied++;
            return;
        } catch (SignatureException failure) {
            if (authRequired(failure)) denied++;
            else uncertain++;
            return;
        }
        throw new GeneralSecurityException("unexpected signature");
    }

    private static boolean authRequired(Throwable error) {
        for (int depth = 0; error != null && depth < 8; depth++, error = error.getCause()) {
            if (error instanceof UserNotAuthenticatedException) return true;
            if (android.os.Build.VERSION.SDK_INT >= 33 && error instanceof android.security.KeyStoreException) {
                android.security.KeyStoreException issue = (android.security.KeyStoreException) error;
                if (issue.getNumericErrorCode() == android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED)
                    return true;
            }
        }
        return false;
    }

    private void prepare(Method method, int step) throws GeneralSecurityException {
        Signature sig = operation(pair.getPrivate());
        Proof request = new Proof(pair.getPublic(), method, step, SystemClock::elapsedRealtime);
        runOnUiThread(() -> {
            if (stopped || isFinishing()) return;
            current = request;
            page(request.wording);
            text(step == 1 ? "The app will use only the method you chose."
                    : "First signature verified. A new attempt without authentication did not sign.", 16);
            button("Start Android prompt " + step, () -> prompt(request, sig, step));
            button("Cancel test", () -> end("Cancelled. No approval."));
        });
    }

    private void prompt(Proof request, Signature sig, int step) {
        if (current != request || pending != null) return;
        page("Waiting for Android…");
        final String label = request.wording;
        final CancellationSignal signal = new CancellationSignal();
        pending = signal;
        try {
            BiometricPrompt.Builder builder = new BiometricPrompt.Builder(this)
                    .setTitle("CC Auth Lab")
                    .setDescription(label)
                    .setAllowedAuthenticators(promptType(request.method))
                    .setConfirmationRequired(true);
            if (request.method == Method.BIOMETRIC) {
                builder.setNegativeButton("Cancel", getMainExecutor(), (d, w) -> cancel(signal));
            }
            builder.build().authenticate(new BiometricPrompt.CryptoObject(sig), signal,
                    getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationError(int code, CharSequence ignored) {
                    if (pending == signal) end("Prompt stopped (" + code + "). No approval.");
                }
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    if (stopped || pending != signal || current != request || isFinishing()) return;
                    pending = null;
                    int type = result.getAuthenticationType();
                    Method actual = type == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC
                            ? Method.BIOMETRIC : type == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL
                            ? Method.SCREEN_LOCK : null;
                    BiometricPrompt.CryptoObject object = result.getCryptoObject();
                    Signature returned = object == null ? null : object.getSignature();
                    page("Checking this signature and testing reuse…");
                    work.execute(() -> complete(request, label, actual, sig, returned, step));
                }
            });
        } catch (Exception e) { end("Cannot start this Android prompt. No approval."); }
    }

    private void complete(Proof request, String label, Method actual, Signature sig,
                          Signature returned, int step) {
        String failure = "Request, method or operation changed";
        try {
            byte[] message = request.input(label, actual, sig, returned);
            failure = "Signing unavailable";
            returned.update(message);
            byte[] signature = returned.sign();
            failure = "Signature invalid or expired";
            check(request.verify(message, signature) == Proof.Result.AUTHENTICATED_ONLY, "verify");
            failure = "Replay accepted";
            check(request.verify(message, signature) == Proof.Result.REJECTED, "replay");
            failure = "Fresh authentication requirement unverified";
            checkDenied();
            passes++;
            if (step == 1) {
                prepare(request.method, 2);
            } else {
                if (uncertain != 0) {
                    stop("2 signatures verified, but Android did not identify the reason for every failed attempt. "
                            + "Result inconclusive. No approval.");
                    return;
                }
                Proof.complete(passes, denied, uncertain);
                stop("2 of 2 signatures verified. Android required authentication on all 3 unprompted attempts. "
                        + "Device authentication only. No owner or approval verified.");
            }
        } catch (Exception e) { stop(failure); }
    }

    private void cancel(CancellationSignal signal) {
        if (pending == signal) end("Cancelled. No approval.");
    }

    private void stop(String message) { runOnUiThread(() -> end(message)); }

    private void end(String message) {
        if (stopped) return;
        stopped = true;
        if (current != null) current.cancel();
        CancellationSignal signal = pending;
        pending = null;
        if (signal != null) signal.cancel();
        page("Removing the temporary key…");
        work.execute(() -> {
            boolean clean = erase();
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                page(clean ? message : "Key cleanup unverified. Close and uninstall the test app.");
                text("No response was exported. No settings were changed.", 16);
                Button close = new Button(this);
                close.setText("Close");
                close.setOnClickListener(v -> finish());
                panel.addView(close);
            });
        });
    }

    private boolean erase() {
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            store.deleteEntry(alias);
            return !store.containsAlias(alias);
        } catch (Exception e) { return false; }
    }

    @Override protected void onDestroy() {
        if (!stopped) {
            stopped = true;
            if (current != null) current.cancel();
            if (pending != null) pending.cancel();
            work.execute(() -> {
                if (!erase()) android.util.Log.w("CCAuthLab", "Uninstall the lab to clear test keys.");
            });
        }
        work.shutdown();
        super.onDestroy();
    }
}
