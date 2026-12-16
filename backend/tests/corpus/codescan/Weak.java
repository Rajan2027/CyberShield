import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.util.Random;

class Weak {
  void hashes() throws Exception {
    MessageDigest a = MessageDigest.getInstance("MD5"); // expect: weak-hash
    MessageDigest b = MessageDigest.getInstance("SHA-1"); // expect: weak-hash
    MessageDigest c = MessageDigest.getInstance("SHA-256");
    MessageDigest d = MessageDigest.getInstance("SHA-512");
    String e = DigestUtils.md5Hex(data); // expect: weak-hash
    String f = DigestUtils.sha256Hex(data);
    // MessageDigest old = MessageDigest.getInstance("MD5");
    String label = "MD5 is shown in the UI only";
  }

  void ciphers() throws Exception {
    Cipher a = Cipher.getInstance("AES"); // expect: ecb-mode
    Cipher b = Cipher.getInstance("AES/ECB/PKCS5Padding"); // expect: ecb-mode
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    Cipher d = Cipher.getInstance("AES/CBC/PKCS5Padding");
    Cipher e = Cipher.getInstance("DES/CBC/PKCS5Padding"); // expect: weak-cipher
    Cipher f = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: weak-cipher
    Cipher g = Cipher.getInstance("RC4"); // expect: weak-cipher
    Cipher h = Cipher.getInstance("RSA/ECB/PKCS1Padding"); // expect: rsa-pkcs1
    Cipher i = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    Cipher j = Cipher.getInstance("ChaCha20-Poly1305");
    IvParameterSpec k = new IvParameterSpec(new byte[16]); // expect: static-iv
    IvParameterSpec l = new IvParameterSpec("0123456789abcdef".getBytes()); // expect: static-iv
    byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv);
    GCMParameterSpec m = new GCMParameterSpec(128, iv);
  }

  void randomness() {
    Random tokenGen = new Random(); // expect: insecure-random-java
    long sessionId = new Random().nextLong(); // expect: insecure-random-java
    String otp = String.valueOf((int) (Math.random() * 1000000)); // expect: insecure-random-java
    Random shuffler = new Random(42);
    int dice = new Random().nextInt(6) + 1;
    double animation = Math.random();
    SecureRandom good = new SecureRandom();
  }

  void tls() throws Exception {
    HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true); // expect: tls-verification-disabled
    builder.setHostnameVerifier(NoopHostnameVerifier.INSTANCE); // expect: tls-verification-disabled
    builder.setHostnameVerifier(SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER); // expect: tls-verification-disabled
    builder.setHostnameVerifier(SSLConnectionSocketFactory.getDefaultHostnameVerifier());
  }

  static class TrustAll implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] c, String a) { } // expect: tls-verification-disabled
    public void checkServerTrusted(X509Certificate[] c, String a) { } // expect: tls-verification-disabled
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
  }

  static class StrictTrust implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { delegate.checkClientTrusted(c, a); }
    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { delegate.checkServerTrusted(c, a); }
    public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
  }

  void keys() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
    g.initialize(1024); // expect: small-rsa-key
    g.initialize(2048);
    g.initialize(4096);
    KeyGenerator kg = KeyGenerator.getInstance("AES"); kg.init(128);
  }

  // --- secrets
  private static final String PASSWORD = "Pr0dDbPassw0rd!2024"; // expect: hardcoded-secret
  private String apiKey = "sk_live_51HxyzABCDEFGH123456"; // expect: hardcoded-secret
  private static final String AWS = "AKIAABCDEFGHIJKLMNOP"; // expect: aws-access-key
  private String pwLabel = "Enter your password";
  private String token = System.getenv("API_TOKEN");
  private String secretName = "";
  private String tokenType = "Bearer";
  // private String old = "Commented0utSecret!";
}
