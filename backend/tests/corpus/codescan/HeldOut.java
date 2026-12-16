package demo;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Random;
import javax.crypto.Cipher;
import javax.net.ssl.HostnameVerifier;

public class HeldOut {
    private static final String DB_PASSWORD = "Hunter2-Hunter2-prod"; // expect: hardcoded-secret
    private static final String ENV_NAME = "production";
    public static final String SEC_TOKEN_BINDING = "Sec-Token-Binding";
    public static final String ACCESS_CONTROL_ALLOW_CREDENTIALS = "Access-Control-Allow-Credentials";
    static final String SHARED_SECRETS_CLASSNAME = "sun.misc.SharedSecrets";
    private static final String PASSWORD_PROMPT = "Please type your password";

    byte[] fingerprint(byte[] in) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // expect: weak-hash
        return md.digest(in);
    }

    byte[] fingerprintOk(byte[] in) throws Exception {
        String alg = "SHA-256";
        return MessageDigest.getInstance(alg).digest(in);
    }

    String generateApiToken() {
        Random r = new Random(); // expect: insecure-random-java
        return Long.toHexString(r.nextLong());
    }

    int rollDie() {
        return new Random().nextInt(6) + 1;
    }

    byte[] wrap(byte[] data, java.security.Key key) throws Exception {
        Cipher c = Cipher.getInstance("DESede/ECB/PKCS5Padding"); // expect: weak-cipher, ecb-mode
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(data);
    }

    HostnameVerifier permissive() {
        return (hostname, session) -> true; // expect: tls-verification-disabled
    }

    void install(javax.net.ssl.HttpsURLConnection conn) {
        conn.setHostnameVerifier((h, s) -> true); // expect: tls-verification-disabled
    }

    String comment() {
        // MessageDigest.getInstance("MD5") was removed in v2
        return "MD5 support was dropped";
    }
}
