package org.codecompanion.authlab;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.concurrent.*;
import static org.codecompanion.authlab.Proof.Method;
import static org.codecompanion.authlab.Proof.Result;

// Desktop-only. Real ECDSA, synthetic participants. No Android callbacks are simulated as device evidence.
public final class Checks {
    static KeyPair pair, other;
    static long time = 100;
    static final Proof.Clock CLOCK = () -> time;

    static Proof request() { return new Proof(pair.getPublic(), Method.BIOMETRIC, 1, CLOCK); }
    static Signature start() throws Exception {
        Signature s = Signature.getInstance(Proof.ALGORITHM);
        s.initSign(pair.getPrivate());
        return s;
    }
    static byte[] sign(KeyPair who, byte[] message) throws Exception {
        Signature s = Signature.getInstance(Proof.ALGORITHM);
        s.initSign(who.getPrivate());
        s.update(message);
        return s.sign();
    }
    static byte[] message(Proof p) throws Exception {
        Signature s = start();
        return p.input(p.wording, p.method, s, s);
    }
    interface Attempt { void run() throws Exception; }
    static void guard(String name, Attempt action) throws Exception {
        try { action.run(); }
        catch (GeneralSecurityException expected) { row(name,"rejected"); return; }
        row(name,"accepted");
    }
    static void row(String name, Object result) { System.out.println(name + " " + result); }

    static void verifyTest(String name) throws Exception {
        time = 100;
        Proof p = request();
        byte[] bytes = message(p);
        if (name.equals("changed-payload")) bytes[0] ^= 1;
        byte[] signature = sign(name.equals("other-key") ? other : pair, bytes);
        if (name.equals("expired")) time += Proof.LIFETIME_MS;
        if (name.equals("backwards")) time--;
        if (name.equals("cancelled")) p.cancel();
        if (name.equals("retry")) p.verify(bytes, signature);
        if (name.equals("invalid-then-valid")) p.verify(bytes, sign(other, bytes));
        if (name.equals("new-session")) p = request();
        row(name, p.verify(bytes, signature));
    }

    static void race() throws Exception {
        Proof p = request();
        byte[] bytes = message(p), sig = sign(pair, bytes);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CyclicBarrier barrier = new CyclicBarrier(8);
        try {
            java.util.List<Future<Result>> results = new java.util.ArrayList<>();
            for (int i = 0; i < 8; i++) results.add(pool.submit(() -> {
                barrier.await(5, TimeUnit.SECONDS);
                return p.verify(bytes, sig);
            }));
            int count = 0;
            for (Future<Result> result : results)
                if (result.get() == Result.AUTHENTICATED_ONLY) count++;
            row("race",count);
        } finally { pool.shutdownNow(); }
    }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        pair = g.generateKeyPair();
        other = g.generateKeyPair();
        Proof.policy(true,true,true,0,2,2);
        Proof.policy(true,true,true,-1,1,1);
        Proof.complete(2,3,0);
        guard("software", () -> Proof.policy(false,true,true,0,2,2));
        guard("software-enforcement", () -> Proof.policy(true,false,true,0,2,2));
        guard("no-auth", () -> Proof.policy(true,true,false,0,2,2));
        guard("cached", () -> Proof.policy(true,true,true,30,2,2));
        guard("unknown-duration", () -> Proof.policy(true,true,true,-2,2,2));
        guard("different-method", () -> Proof.policy(true,true,true,0,2,1));
        guard("incomplete", () -> Proof.complete(1,3,0));
        guard("missing-denial", () -> Proof.complete(2,2,0));
        guard("ambiguous-denial", () -> Proof.complete(2,3,1));
        Proof p = request();
        Signature s = start(), foreign = start();
        guard("wrong-operation", () -> p.input(p.wording,p.method,s,foreign));
        guard("no-operation", () -> p.input(p.wording,p.method,null,null));
        guard("wrong-callback", () -> p.input(p.wording, Method.SCREEN_LOCK,s,s));
        guard("wrong-label", () -> p.input("A different request",p.method,s,s));
        time += Proof.LIFETIME_MS;
        guard("late-callback", () -> p.input(p.wording,p.method,s,s));
        time = 100;
        p.cancel();
        guard("cancelled-callback", () -> p.input(p.wording,p.method,s,s));
        for (String name : Arrays.asList("changed-payload","other-key","expired","backwards",
                "cancelled","retry","invalid-then-valid","new-session")) verifyTest(name);
        race();
        for (Method method : Method.values()) {
            for (int step = 1; step <= 2; step++) {
                Proof test = new Proof(pair.getPublic(), method, step, CLOCK);
                byte[] m = message(test);
                row(method.name()+"-"+step,test.verify(m,sign(pair,m)));
            }
        }
    }
}
