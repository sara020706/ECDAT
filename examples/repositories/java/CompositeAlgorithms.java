package com.example.corpus;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;

/**
 * JCA composite algorithm tokens.
 *
 * This is the file that matters most for the Stage 1 regression: SHA256withRSA must
 * resolve to RSA (quantum-vulnerable), not SHA-256 (quantum-impact). Getting that
 * backwards silently under-reports every RSA signature in a Java codebase.
 */
public class CompositeAlgorithms {

    // ---- Signatures: <digest>with<signingAlgorithm> ----------------------

    /** THE Stage 1 regression case. Primary algorithm is RSA, digest is SHA-256. */
    public Signature sha256WithRsa() throws Exception {
        return Signature.getInstance("SHA256withRSA");
    }

    public Signature sha1WithRsa() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }

    public Signature sha512WithRsa() throws Exception {
        return Signature.getInstance("SHA512withRSA");
    }

    public Signature sha256WithEcdsa() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    public Signature sha384WithEcdsa() throws Exception {
        return Signature.getInstance("SHA384withECDSA");
    }

    /** DSA signature generation is withdrawn by FIPS 186-5. */
    public Signature sha1WithDsa() throws Exception {
        return Signature.getInstance("SHA1withDSA");
    }

    /** RSASSA-PSS: the MGF appears in the token. */
    public Signature rsaPss() throws Exception {
        return Signature.getInstance("SHA256withRSAandMGF1");
    }

    public Signature ed25519() throws Exception {
        return Signature.getInstance("Ed25519");
    }

    // ---- Provider-specific spellings -----------------------------------
    //
    // BouncyCastle registers the reversed <signer>with<digest> order for several
    // signatures. An earlier parser took the right-hand half unconditionally and
    // emitted algorithm="SHA1", hash="ECDSA" -- asserting that ECDSA is a hash.

    /** Reversed spelling. Primary algorithm is ECDSA, digest is SHA-1. */
    public Signature ecdsaWithSha1Reversed() throws Exception {
        return Signature.getInstance("ECDSAWITHSHA1", "BC");
    }

    /** Reversed spelling for DSA. */
    public Signature dsaWithSha1Reversed() throws Exception {
        return Signature.getInstance("DSAWITHSHA1", "BC");
    }

    /** Signature with a provider encoding suffix, not a cipher transformation. */
    public Signature rsaPssEncoded() throws Exception {
        return Signature.getInstance("SHA256withRSA/PSS", "BC");
    }

    /** SHA-512/256 is one NIST digest; the slash is not a transformation. */
    public MessageDigest sha512Truncated() throws Exception {
        return MessageDigest.getInstance("SHA-512/256");
    }

    /** Poly1305 is a whole primitive name, not a construction over a digest. */
    public Mac poly1305() throws Exception {
        return Mac.getInstance("Poly1305", "BC");
    }

    // ---- Cipher transformations: <algorithm>/<mode>/<padding> -----------

    public Cipher aesGcm() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public Cipher aesCbc() throws Exception {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");
    }

    /** Triple DES, disallowed for encryption by NIST after 2023. */
    public Cipher tripleDes() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }

    /** Single DES, withdrawn in 2005. */
    public Cipher singleDes() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding");
    }

    /** ECB mode leaks plaintext structure. */
    public Cipher aesEcb() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public Cipher rsaOaep() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    // ---- Digests --------------------------------------------------------

    public MessageDigest md5() throws Exception {
        return MessageDigest.getInstance("MD5");
    }

    public MessageDigest sha1() throws Exception {
        return MessageDigest.getInstance("SHA-1");
    }

    public MessageDigest sha256() throws Exception {
        return MessageDigest.getInstance("SHA-256");
    }

    public MessageDigest sha3() throws Exception {
        return MessageDigest.getInstance("SHA3-256");
    }

    // ---- MACs and KDFs --------------------------------------------------

    public Mac hmacSha256() throws Exception {
        return Mac.getInstance("HmacSHA256");
    }

    public Mac hmacSha1() throws Exception {
        return Mac.getInstance("HmacSHA1");
    }

    public SecretKeyFactory pbkdf2() throws Exception {
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    }

    public PBEKeySpec pbeSpec(char[] password, byte[] salt) {
        return new PBEKeySpec(password, salt, 310000, 256);
    }

    // ---- Key generation with explicit sizes -----------------------------

    public KeyPairGenerator rsa2048() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator;
    }

    public KeyPairGenerator rsa4096() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);
        return generator;
    }

    public RSAKeyGenParameterSpec rsaSpec() {
        return new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
    }

    public ECGenParameterSpec p256() {
        return new ECGenParameterSpec("secp256r1");
    }

    public ECGenParameterSpec p384() {
        return new ECGenParameterSpec("secp384r1");
    }

    public KeyGenerator aes256() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator;
    }

    public SecretKeySpec aesKeySpec(byte[] raw) {
        return new SecretKeySpec(raw, "AES");
    }

    public GCMParameterSpec gcmSpec(byte[] iv) {
        return new GCMParameterSpec(128, iv);
    }

    // ---- TLS ------------------------------------------------------------

    public SSLContext tls13() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    /** Deprecated by RFC 8996. */
    public SSLContext tls10() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }

    public SecureRandom random() throws Exception {
        return SecureRandom.getInstance("SHA1PRNG");
    }

    // ---- JWT ------------------------------------------------------------

    public String signJwt(java.security.Key key) {
        return Jwts.builder().setSubject("user").signWith(key, SignatureAlgorithm.RS256).compact();
    }

    public String signJwtEs256(java.security.Key key) {
        return Jwts.builder().setSubject("user").signWith(key, SignatureAlgorithm.ES256).compact();
    }

    // ---- Ambiguous: algorithm supplied at runtime -----------------------

    /** The token is a variable. No algorithm can be claimed. */
    public Cipher cipherFromConfig(String transformation) throws Exception {
        return Cipher.getInstance(transformation);
    }

    public Signature signatureFromConfig(String algorithm) throws Exception {
        return Signature.getInstance(algorithm);
    }
}
