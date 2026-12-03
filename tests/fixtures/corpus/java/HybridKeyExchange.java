package com.example.transport.handshake;

import static java.security.spec.NamedParameterSpec.ML_DSA_65;
import static java.security.spec.NamedParameterSpec.ML_KEM_1024;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;

/**
 * The application-layer key exchange between the edge and the vault.
 * Classical X25519 is kept beside ML-KEM until every edge node is upgraded.
 */
public class HybridKeyExchange {

    record Session(SecretKey classical, KEM.Encapsulated pq) {}

    public KeyPair newKemKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768"); // expect: java-ml-kem-768
        return g.generateKeyPair();
    }

    public KeyPair newLongTermKemKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM"); // expect: java-ml-kem
        g.initialize(ML_KEM_1024); // expect: java-spec-ml-kem-1024
        return g.generateKeyPair();
    }

    public KeyPair newSmallKemKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");  // expect: java-ml-kem
        g.initialize(NamedParameterSpec.ML_KEM_512); // expect: java-spec-ml-kem-512
        return g.generateKeyPair();
    }

    public KEM.Encapsulated encapsulate(PublicKey peer) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM"); // expect: java-ml-kem
        return kem.newEncapsulator(peer).encapsulate();
    }

    public SecretKey classicalShare(KeyPair mine, PublicKey peer) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519"); // expect: java-x25519
        ka.init(mine.getPrivate());
        ka.doPhase(peer, true);
        return ka.generateSecret("TlsPremasterSecret");
    }

    public byte[] legacyEcdh(KeyPair mine, PublicKey peer) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // expect: java-ecdh
        ka.init(mine.getPrivate());
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }

    public byte[] legacyDh(KeyPair mine, PublicKey peer) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("DH"); // expect: java-dh
        ka.init(mine.getPrivate());
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }

    public KeyPair newIdentityKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA"); // expect: java-ml-dsa
        g.initialize(ML_DSA_65); // expect: java-spec-ml-dsa-65
        return g.generateKeyPair();
    }

    public KeyPair newRootKey() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-87").generateKeyPair(); // expect: java-ml-dsa-87
    }

    public KEM kemFor(String configured) throws Exception {
        return KEM.getInstance(configured); // expect: java-kem-selection
    }

    public KeyAgreement agreementFor(String configured) throws Exception {
        return KeyAgreement.getInstance(configured); // expect: java-key-agreement-selection
    }
}
