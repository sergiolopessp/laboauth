package br.com.empresa.oauth21;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Emissor e validador mínimo de JWT assinado com RS256 (SHA256withRSA)
 * usando apenas APIs nativas do JDK + Jackson, com exposição de JWKS (RFC 7517).
 */
public final class JwtRsaSigner {

    private static final Base64.Encoder B64_URL_ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_URL_DEC = Base64.getUrlDecoder();

    private final ObjectMapper mapper;
    private final String keyId;
    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;

    public JwtRsaSigner(ObjectMapper mapper) {
        this.mapper = mapper;
        this.keyId = "oauth21-lab-key-" + UUID.randomUUID().toString().substring(0, 8);
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair pair = kpg.generateKeyPair();
            this.privateKey = (RSAPrivateKey) pair.getPrivate();
            this.publicKey = (RSAPublicKey) pair.getPublic();
        } catch (Exception e) {
            throw new IllegalStateException("Falha ao inicializar par de chaves RSA", e);
        }
    }

    public String sign(Map<String, Object> claims) {
        try {
            Map<String, Object> header = Map.of(
                    "alg", "RS256",
                    "typ", "JWT",
                    "kid", keyId
            );
            String encodedHeader = B64_URL_ENC.encodeToString(mapper.writeValueAsBytes(header));
            String encodedPayload = B64_URL_ENC.encodeToString(mapper.writeValueAsBytes(claims));
            String signingInput = encodedHeader + "." + encodedPayload;

            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(privateKey);
            sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            String encodedSignature = B64_URL_ENC.encodeToString(sig.sign());

            return signingInput + "." + encodedSignature;
        } catch (Exception e) {
            throw new IllegalStateException("Falha ao assinar JWT", e);
        }
    }

    public Map<String, Object> verifyAndParse(String token, String expectedIssuer, String expectedAudience) {
        if (token == null || token.isBlank()) {
            throw new SecurityException("Token ausente");
        }
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new SecurityException("Formato JWT inválido");
        }
        try {
            String signingInput = parts[0] + "." + parts[1];
            byte[] signatureBytes = B64_URL_DEC.decode(parts[2]);

            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(publicKey);
            sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            if (!sig.verify(signatureBytes)) {
                throw new SecurityException("Assinatura RS256 inválida");
            }

            Map<String, Object> claims = mapper.readValue(
                    B64_URL_DEC.decode(parts[1]),
                    new TypeReference<>() {}
            );

            Object iss = claims.get("iss");
            if (!expectedIssuer.equals(iss)) {
                throw new SecurityException("Issuer (iss) inválido: " + iss);
            }

            Object expObj = claims.get("exp");
            if (!(expObj instanceof Number expNum) || Instant.now().getEpochSecond() >= expNum.longValue()) {
                throw new SecurityException("Token expirado");
            }

            // OAuth 2.1 + RFC 8707: validação estrita de audience (aud) contra Confused Deputy
            Object audObj = claims.get("aud");
            boolean audMatch = false;
            if (audObj instanceof String s) {
                audMatch = expectedAudience.equals(s);
            } else if (audObj instanceof List<?> list) {
                audMatch = list.contains(expectedAudience);
            }
            if (!audMatch) {
                throw new SecurityException("Audience (aud) não autorizado para este Resource Server: " + audObj);
            }

            return claims;
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("Erro ao validar JWT: " + e.getMessage(), e);
        }
    }

    public Map<String, Object> buildJwks() {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("alg", "RS256");
        jwk.put("use", "sig");
        jwk.put("kid", keyId);
        jwk.put("n", toUnsignedBase64Url(publicKey.getModulus()));
        jwk.put("e", toUnsignedBase64Url(publicKey.getPublicExponent()));
        return Map.of("keys", List.of(jwk));
    }

    private static String toUnsignedBase64Url(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] trimmed = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, trimmed, 0, trimmed.length);
            bytes = trimmed;
        }
        return B64_URL_ENC.encodeToString(bytes);
    }
}
