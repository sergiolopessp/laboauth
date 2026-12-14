package br.com.empresa.oauth21;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Gerador e validador de PKCE (Proof Key for Code Exchange - RFC 7636)
 * estritamente alinhado ao OAuth 2.1 (somente método S256).
 */
public final class PkceGenerator {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder BASE64_URL = Base64.getUrlEncoder().withoutPadding();

    public record PkcePair(String codeVerifier, String codeChallenge) {}

    private PkceGenerator() {}

    public static PkcePair generate() {
        // 32 bytes aleatórios -> 43 caracteres em Base64URL (RFC 7636 exige entre 43 e 128)
        byte[] randomBytes = new byte[32];
        SECURE_RANDOM.nextBytes(randomBytes);
        String codeVerifier = BASE64_URL.encodeToString(randomBytes);
        String codeChallenge = computeS256Challenge(codeVerifier);
        return new PkcePair(codeVerifier, codeChallenge);
    }

    public static String computeS256Challenge(String codeVerifier) {
        if (codeVerifier == null || codeVerifier.length() < 43 || codeVerifier.length() > 128) {
            throw new IllegalArgumentException("code_verifier deve ter entre 43 e 128 caracteres (RFC 7636)");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
            return BASE64_URL.encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponível na JVM", e);
        }
    }

    public static boolean verifyS256(String codeVerifier, String expectedCodeChallenge) {
        if (codeVerifier == null || expectedCodeChallenge == null) {
            return false;
        }
        try {
            String computed = computeS256Challenge(codeVerifier);
            return MessageDigest.isEqual(
                    computed.getBytes(StandardCharsets.US_ASCII),
                    expectedCodeChallenge.getBytes(StandardCharsets.US_ASCII)
            );
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static void main(String[] args) {
        PkcePair pkce = PkceGenerator.generate();
        System.out.println("code_verifier  (fica na memória do cliente): " + pkce.codeVerifier());
        System.out.println("code_challenge (vai no /authorize com S256): " + pkce.codeChallenge());
    }
}
