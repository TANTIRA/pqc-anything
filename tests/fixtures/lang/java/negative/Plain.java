package app;

import java.util.ArrayList;
import java.util.List;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

/** Signs nothing: no RSA, no MD5, no Cipher.getInstance("DES") here. */
class Plain {
    // RSA and DES are named only in this comment.
    static class Signature {
        static Signature getInstance(String name) {
            return new Signature();
        }
    }

    void run() throws Exception {
        List<String> names = new ArrayList<>();
        MessageDigest.getInstance("SHA-256");
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        Cipher.getInstance("AES_256/GCM/NoPadding");
        Signature.getInstance("mine");
    }
}
