package com.example.integration.partner;

import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

/**
 * Decrypts payloads from partners that still send the old formats.
 * Each method names the partner contract it serves.
 */
class LegacyPayloadCipher {
    private static final String MODE = "/CBC/PKCS5Padding";

    byte[] fromBankFeed(byte[] key, byte[] iv, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: java-3des
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DESede"), new IvParameterSpec(iv));
        return c.doFinal(data);
    }

    byte[] fromPosTerminals(byte[] key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding"); // expect: java-des
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DES"));
        return c.doFinal(data);
    }

    byte[] fromLoyaltyApp(byte[] key, byte[] data) throws Exception {
        Cipher rc4 = Cipher.getInstance("RC4"); // expect: java-rc4
        rc4.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "RC4"));
        return rc4.doFinal(data);
    }

    byte[] fromWarehouse(byte[] key, byte[] iv, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES" + MODE); // expect: java-aes
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c.doFinal(data);
    }

    byte[] fromCourier(byte[] key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES_128/ECB/NoPadding"); // expect: java-aes-128
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c.doFinal(data);
    }

    byte[] wrapForMainframe(java.security.PublicKey pub, byte[] sessionKey) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding", "SunJCE"); // expect: java-rsa-cipher
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(sessionKey);
    }

    byte[] decryptWith(String transformation, SecretKey key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance(transformation); // expect: java-cipher-selection
        c.init(Cipher.DECRYPT_MODE, key);
        return c.doFinal(data);
    }

    /** The checksum field partners send next to each payload. */
    boolean checksumMatches(byte[] data, byte[] expected) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("md5"); // expect: java-md5
        return MessageDigest.isEqual(md5.digest(data), expected);
    }

    boolean legacyChecksumMatches(byte[] data, byte[] expected) throws Exception {
        return MessageDigest.isEqual(MessageDigest.getInstance("SHA1").digest(data), expected); // expect: java-sha1
    }
}
