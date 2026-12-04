package com.example.mesh;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KeyAgreement;

/** Session keys between mesh peers, written the way the JEP 324 example does it. */
public final class PeerKeyAgreement {

    public static KeyPair newEphemeral() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("XDH"); // expect: java-x25519
        kpg.initialize(NamedParameterSpec.X25519); // expect: java-spec-x25519
        return kpg.generateKeyPair();
    }

    public static KeyPair newLongTermPeerKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X448"); // expect: java-x448
        return kpg.generateKeyPair();
    }

    public static byte[] sharedSecret(KeyPair mine, PublicKey theirs) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("XDH"); // expect: java-x25519
        ka.init(mine.getPrivate());
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    public static byte[] signHello(KeyPair identity, byte[] hello) throws Exception {
        Signature sig = Signature.getInstance("EdDSA"); // expect: java-ed25519
        sig.initSign(identity.getPrivate());
        sig.update(hello);
        return sig.sign();
    }

    public static KeyPair newAuditKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed448"); // expect: java-ed448
        return kpg.generateKeyPair();
    }
}
