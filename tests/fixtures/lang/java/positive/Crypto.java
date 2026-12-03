package app;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;
import javax.crypto.*;

class Crypto {
    void run(String alg) throws Exception {
        KeyPairGenerator.getInstance("RSA");
        Signature.getInstance("SHA256withECDSA");
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM");
        kem.initialize(NamedParameterSpec.ML_KEM_768);
        MessageDigest.getInstance("MD5");
        Cipher.getInstance(alg);
        KeyAgreement.getInstance("XDH");
        KeyPairGenerator.getInstance("X448");
        kem.initialize(NamedParameterSpec.X25519);
        Signature.getInstance("EdDSA");
        kem.initialize(NamedParameterSpec.ED448);
    }
}
