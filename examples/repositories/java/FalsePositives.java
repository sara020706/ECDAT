package com.example.corpus;

import java.util.List;
import java.util.Map;

/**
 * Algorithm names in Javadoc, comments, string constants, field names, enum members
 * and method names -- with no cryptographic API call anywhere.
 *
 * <p>Java is where this control matters most: JCA selects algorithms by string, so a
 * text-matching scanner would flag every one of the constants below. Matching
 * {@code getInstance} call expressions instead makes them non-findings structurally.
 *
 * <p>EXPECTED FINDINGS: zero.
 *
 * @see <a href="https://example.com/crypto">Our SHA256withRSA migration plan</a>
 */
public class FalsePositives {

    // We removed MessageDigest.getInstance("MD5") in release 3.2.
    // Cipher.getInstance("DES/CBC/PKCS5Padding") was the old default -- do not restore.
    // TODO: replace SHA256withRSA with ML-DSA once BouncyCastle ships it.
    // Signature.getInstance("SHA1withRSA");   <-- commented out, must not be detected

    /** A constant naming a composite algorithm. Never passed to a factory here. */
    public static final String LEGACY_SIGNATURE_ALGORITHM = "SHA256withRSA";

    public static final String LEGACY_TRANSFORMATION = "AES/CBC/PKCS5Padding";

    public static final String FORBIDDEN_DIGEST = "MD5";

    public static final int MINIMUM_RSA_KEY_SIZE = 3072;

    public static final List<String> SUPPORTED_ALGORITHMS =
            List.of("RSA", "ECDSA", "AES/GCM/NoPadding", "HmacSHA256", "ML-KEM-768");

    public static final Map<String, String> ALGORITHM_LABELS =
            Map.of("RS256", "RSA with SHA-256", "ES256", "ECDSA with SHA-256");

    /** An enum of names. Declaring a label performs no cryptography. */
    public enum AlgorithmLabel {
        RSA,
        ECDSA,
        AES,
        MD5,
        SHA_1,
        ML_KEM
    }

    // Field names that read like cryptography.
    private String rsaMigrationOwner = "platform-security";
    private int ecdsaRolloutPercentage = 45;
    private boolean md5LegacyFlag = false;
    private String sha256ColumnName = "content_sha256";
    private String aesConfigPath = "/etc/app/aes.conf";

    /** Formats a policy string. Contains "RSA"; does no cryptography. */
    public String describeRsaPolicy() {
        return "RSA keys must be at least " + MINIMUM_RSA_KEY_SIZE + " bits";
    }

    /** String comparison against names. Not a cryptographic operation. */
    public boolean isAlgorithmAllowed(String name) {
        return SUPPORTED_ALGORITHMS.contains(name);
    }

    /** Named "getInstance" but on this class, not a JCA factory. */
    public static FalsePositives getInstance() {
        return new FalsePositives();
    }

    /** Named "sign" and signs nothing. */
    public String signOff(String approver) {
        return "approved by " + approver;
    }

    /** Named "verify" and verifies arithmetic. */
    public boolean verifyInvoiceTotal(int expected, int actual) {
        return expected == actual;
    }

    /** Named "digest" and summarises text. */
    public String digestSummary(String text) {
        return text.length() > 80 ? text.substring(0, 80) + "..." : text;
    }

    /** Contains "with" between words -- must not parse as a composite token. */
    public boolean connectWithRetry(int attempts) {
        return attempts > 0;
    }

    /** A local variable holding an algorithm name, still never used to get an instance. */
    public String buildAuditLine() {
        String algorithm = "SHA256withRSA";
        String transformation = "DESede/CBC/PKCS5Padding";
        return "audit: " + algorithm + " / " + transformation;
    }

    /**
     * A user class whose simple name collides with a JCA factory.
     *
     * <p>An earlier version of the scanner reduced any receiver to its simple name,
     * so {@code Signature.getInstance("audit-v2")} below was read as JCA and
     * "audit-v2" was written into the evidence as an algorithm at full confidence.
     * The import above resolves {@code Signature} to this class, not the JDK one.
     */
    public String auditSignature() {
        return AuditSignature.getInstance("audit-v2").describe();
    }

    /** The colliding class itself. Performs no cryptography. */
    public static class AuditSignature {
        private final String version;

        private AuditSignature(String version) {
            this.version = version;
        }

        public static AuditSignature getInstance(String version) {
            return new AuditSignature(version);
        }

        public String describe() {
            return "audit format " + version;
        }
    }

    /** A class whose name contains an algorithm. Holds metadata only. */
    public static class EcdsaKeyMetadata {
        private final String curveName;

        public EcdsaKeyMetadata(String curveName) {
            this.curveName = curveName;
        }

        public String summary() {
            return "ECDSA key on " + curveName;
        }
    }
}
