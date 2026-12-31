package org.codecompanion.authlab;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;

/** One synthetic, in-memory use. No identity, decision or authorization result. */
final class Proof {
    interface Clock { long now(); }
    enum Method { BIOMETRIC, SCREEN_LOCK }
    enum Result { AUTHENTICATED_ONLY, REJECTED }

    static final String ALGORITHM = "SHA256withECDSA";
    static final long LIFETIME_MS = 90000;
    private static final SecureRandom random = new SecureRandom();

    static void check(boolean ok, String reason) throws GeneralSecurityException {
        if (!ok) throw new GeneralSecurityException(reason);
    }

    static void policy(boolean hardware, boolean enforced, boolean required,
                       int duration, int requested, int reported) throws GeneralSecurityException {
        check(hardware, "software key");
        check(enforced, "software authentication");
        check(required, "no requirement");
        // KeyInfo documents -1. Some Android providers report 0 for an absent timeout.
        check(duration == -1 || duration == 0, "cached authentication");
        check(requested == reported, "unexpected key method");
    }

    static void complete(int verified, int denied, int uncertain) throws GeneralSecurityException {
        check(verified == 2 && denied == 3 && uncertain == 0, "incomplete");
    }

    final String wording;
    final Method method;
    private final PublicKey key;
    private final byte[] message;
    private final Clock clock;
    private final long issued;
    private boolean used;

    Proof(PublicKey key, Method method, int step, Clock clock) {
        if (step != 1 && step != 2) throw new IllegalArgumentException();
        this.clock = clock;
        issued = clock.now();
        this.key = key;
        this.method = method;
        wording = "Test " + step + " of 2. Authenticate once. No changes or permissions.";
        byte[] prefix = ("CC-Auth-Lab-v1\n" + method.name() + "\n" + wording + "\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] nonce = new byte[32];
        random.nextBytes(nonce);
        message = Arrays.copyOf(prefix, prefix.length + nonce.length);
        System.arraycopy(nonce, 0, message, prefix.length, nonce.length);
    }

    synchronized void cancel() { used = true; }

    private boolean current() {
        long age = clock.now() - issued;
        return age >= 0 && age < LIFETIME_MS;
    }

    synchronized byte[] input(String shown, Method actual, Signature pending, Signature returned)
            throws GeneralSecurityException {
        check(!used && current(), "inactive");
        check(wording.equals(shown), "changed label");
        check(actual == method, "changed method");
        check(pending != null && returned == pending, "changed operation");
        return message.clone();
    }

    // The verifier knows the signed bytes. It cannot see what the user saw.
    synchronized Result verify(byte[] received, byte[] signature) throws GeneralSecurityException {
        if (used) return Result.REJECTED;
        used = true;
        if (!current() || !Arrays.equals(message, received)) return Result.REJECTED;
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(key);
        verifier.update(received);
        if (!verifier.verify(signature) || !current()) return Result.REJECTED;
        return Result.AUTHENTICATED_ONLY;
    }
}
