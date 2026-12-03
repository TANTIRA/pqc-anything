package com.example.auth.jwt;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

/** Signs and verifies compact JWS tokens for the session service. */
public class JwtSigner {
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final PrivateKey key;
    private final String alg;

    public JwtSigner(PrivateKey key, String alg) {
        this.key = key;
        this.alg = alg;
    }

    public String sign(String headerJson, String payloadJson) throws Exception {
        String input = B64.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        Signature s = signatureFor(alg);
        s.initSign(key);
        s.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + B64.encodeToString(s.sign());
    }

    private static Signature signatureFor(String alg) throws Exception {
        switch (alg) {
            case "RS256":
                return Signature.getInstance("SHA256withRSA"); // expect: java-rsa-signature
            case "PS256":
                return Signature.getInstance("RSASSA-PSS"); // expect: java-rsa-signature
            case "ES256":
                return Signature.getInstance("SHA256with" + "ECDSA"); // expect: java-ecdsa-signature
            case "ES384":
                return Signature.getInstance( // expect: java-ecdsa-signature
                        "SHA384withECDSA");
            case "EdDSA":
                return Signature.getInstance("Ed25519"); // expect: java-ed25519
            default:
                throw new IllegalArgumentException("unsupported alg " + alg);
        }
    }

    public static boolean verify(PublicKey pub, String jwsAlg, byte[] input, byte[] sig) throws Exception {
        Signature v = Signature.getInstance(jwsAlg); // expect: java-signature-selection
        v.initVerify(pub);
        v.update(input);
        return v.verify(sig);
    }

    public static KeyPair newEdKey() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); // expect: java-ed25519
    }

    public static boolean verifyLegacyDsa(PublicKey pub, byte[] input, byte[] sig) throws Exception {
        Signature v = Signature.getInstance("SHA1withDSA"); // expect: java-dsa-signature
        v.initVerify(pub);
        v.update(input);
        return v.verify(sig);
    }
}
