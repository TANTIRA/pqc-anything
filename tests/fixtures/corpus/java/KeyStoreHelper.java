package com.example.billing.security;

import java.io.InputStream;
import java.security.*;
import java.security.cert.Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;

/**
 * Loads the service keystore and makes the keys the billing service signs invoices with.
 * The RSA keys here predate the migration plan; see MIGRATION.md.
 */
public final class KeyStoreHelper {
    private static final String KEY_ALG = "RSA";

    private final KeyStore store;

    public KeyStoreHelper(InputStream in, char[] password) throws Exception {
        this.store = KeyStore.getInstance("PKCS12");
        this.store.load(in, password);
    }

    public KeyPair newInvoiceKey() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(KEY_ALG); // expect: java-rsa-key-pair
        gen.initialize(3072);
        return gen.generateKeyPair();
    }

    public KeyPair newDeviceKey() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC"); // expect: java-ec-key-pair
        gen.initialize(256);
        return gen.generateKeyPair();
    }

    public KeyPair newKey(String algorithm, int bits) throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(algorithm); // expect: java-key-pair-generator-selection
        gen.initialize(bits);
        return gen.generateKeyPair();
    }

    public PublicKey readPublic(byte[] der) throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der)); // expect: java-rsa-key-pair
    }

    public PrivateKey readLegacyDsa(byte[] der) throws GeneralSecurityException {
        KeyFactory kf = KeyFactory.getInstance("DSA"); // expect: java-dsa-key-pair
        return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /** Prints the SHA-1 thumbprint operators know from the old console. */
    public String thumbprint(String alias) throws Exception {
        Certificate cert = store.getCertificate(alias);
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1"); // expect: java-sha1
        return HexFormat.of().formatHex(sha1.digest(cert.getEncoded()));
    }

    public String fingerprint(byte[] encoded) throws Exception {
        MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(encoded));
    }
}
