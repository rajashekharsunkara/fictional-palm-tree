package org.codecompanion.confirmationlab;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.security.ConfirmationCallback;
import android.security.ConfirmationPrompt;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.WindowManager;
import android.widget.*;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

// Only a fixed synthetic question. Never read a project, receive intents with data,
// access the network, request device identifiers, or send the response automatically.
public final class Review extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final String alias = "cc-lab-" + java.util.UUID.randomUUID();
    private LinearLayout panel;
    private TextView status;
    private ConfirmationPrompt active;
    private byte[] export;

    private TextView label(String text) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextSize(17);
        v.setPadding(0, 16, 0, 16);
        panel.addView(v);
        return v;
    }

    private void page(String title) {
        panel.removeAllViews();
        label("Code Companion  /  Android lab").setTextSize(21);
        status = label(title);
    }

    private void button(String title, Runnable action) {
        Button b = new Button(this);
        b.setText(title);
        b.setAllCaps(false);
        b.setOnClickListener(v -> action.run());
        panel.addView(b);
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        int inset = (int)(24 * getResources().getDisplayMetrics().density);
        panel.setPadding(inset, inset * 2, inset, inset * 2);
        scroll.addView(panel);
        setContentView(scroll);
        page("Checking for Android Protected Confirmation…");
        if (!ConfirmationPrompt.isSupported(this)) {
            page("Protected Confirmation is unavailable on this device or configuration. No answer recorded.");
            return;
        }
        page("This device reports support. The test uses a fictional project. No edits or permissions.");
        label("Enter the 32 characters from the independent lab computer. Never enter a password or sign-in code.");
        EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setSaveEnabled(false);
        input.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        panel.addView(input);
        button("Prepare one review", () -> {
            String code = input.getText().toString().trim().toLowerCase(Locale.ROOT);
            if (!code.matches("[a-f0-9]{32}")) {
                input.setError("Use the 32 hexadecimal characters shown in the lab.");
                return;
            }
            page("Preparing a temporary device key…");
            worker.execute(() -> prepare(code));
        });
    }

    private static String hex(byte[] data) {
        StringBuilder out = new StringBuilder();
        for (byte b : data) out.append(String.format(Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }

    private static String encode(byte[] data) {
        return Base64.encodeToString(data, Base64.NO_WRAP);
    }

    private static byte[] sign(PrivateKey key, byte[] data) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(data);
        return signer.sign();
    }

    private void prepare(String code) {
        try {
            byte[] challenge = code.getBytes(StandardCharsets.US_ASCII);
            KeyPairGenerator gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            gen.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserConfirmationRequired(true)
                    .setAttestationChallenge(challenge).build());
            KeyPair pair = gen.generateKeyPair();
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            JSONArray chain = new JSONArray();
            for (Certificate cert : store.getCertificateChain(alias)) chain.put(encode(cert.getEncoded()));
            String pin = hex(MessageDigest.getInstance("SHA-256").digest(pair.getPublic().getEncoded()));
            // A successful signature without confirmation disqualifies the device.
            try {
                sign(pair.getPrivate(), challenge);
                stop("The key signed without confirmation. Test failed.");
                return;
            } catch (SignatureException | InvalidKeyException expected) {
                // This alone proves nothing. A valid post-confirmation signature is still required.
            }
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                page("Compare this temporary public key directly with the independent computer.");
                label(pin).setTypeface(android.graphics.Typeface.MONOSPACE);
                label("Demo project, revision 1. Should the preview leave target.txt unchanged? No action will run.");
                button("Record preserve", () -> prompt(code, true, pair.getPrivate(), chain));
                button("Record refusal", () -> prompt(code, false, pair.getPrivate(), chain));
                button("Cancel without answering", () -> stop("Cancelled. No response."));
            });
        } catch (Exception e) {
            stop("Could not prepare a confirmation key. No response.");
        }
    }

    private void prompt(String code, boolean preserve, PrivateKey key, JSONArray chain) {
        page("Check the choice in Android's protected prompt.");
        String statement = Statement.text(code, preserve);
        try {
            active = new ConfirmationPrompt.Builder(this).setPromptText(statement)
                .setExtraData(code.getBytes(StandardCharsets.US_ASCII)).build();
            active.presentPrompt(getMainExecutor(), new ConfirmationCallback() {
                @Override public void onConfirmed(byte[] data) {
                    active = null;
                    if (isFinishing() || isDestroyed()) return;
                    worker.execute(() -> {
                        try {
                            byte[] sig = sign(key, data);
                            byte[] response = new JSONObject().put("chain", chain).put("message", encode(data))
                                .put("signature", encode(sig)).toString().getBytes(StandardCharsets.UTF_8);
                            erase();
                            runOnUiThread(() -> offer(response));
                        } catch (Exception e) { stop("Signing failed. No response."); }
                    });
                }
                @Override public void onDismissed() { stop("Dismissed. No response."); }
                @Override public void onCanceled() { stop("Cancelled. No response."); }
                @Override public void onError(Throwable e) { stop("Device confirmation error. No response."); }
            });
        } catch (Exception e) { stop("Protected prompt unavailable. No response."); }
    }

    private void offer(byte[] data) {
        if (isDestroyed() || isFinishing()) return;
        export = data;
        page("Signed locally. Verification is still pending.");
        label("The file contains the choice and device certificate chain. Keep it private. Use local storage and transfer only to your independent verifier.");
        button("Save private test response", () -> startActivityForResult(
            new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/json").putExtra(Intent.EXTRA_TITLE, "cc-review.json"), 1));
        button("Discard", this::finish);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != 1 || result != RESULT_OK || data == null || export == null) return;
        try (OutputStream out = getContentResolver().openOutputStream(data.getData(), "wt")) {
            out.write(export);
        } catch (Exception e) {
            status.setText("Save failed. Discard any incomplete copy.");
            return;
        }
        export = null;
        page("Saved. Verify privately on the lab computer. No permissions granted.");
    }

    private void erase() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        store.deleteEntry(alias);
    }

    private void stop(String reason) {
        runOnUiThread(() -> {
            if (!isDestroyed() && !isFinishing()) page(reason);
        });
    }

    @Override protected void onDestroy() {
        if (active != null) {
            try { active.cancelPrompt(); } catch (IllegalStateException alreadyFinished) { active = null; }
        }
        worker.execute(() -> {
            try { erase(); } catch (Exception e) {
                android.util.Log.w("CCReviewLab", "Key cleanup failed. Uninstall the lab app.");
            }
        });
        worker.shutdown();
        super.onDestroy();
    }
}
