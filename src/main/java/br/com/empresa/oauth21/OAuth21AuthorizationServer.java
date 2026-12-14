package br.com.empresa.oauth21;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

/**
 * Authorization Server educacional estritamente compatível com OAuth 2.1:
 *  - PKCE obrigatório (somente S256) para TODOS os clientes (públicos e confidenciais)
 *  - Implicit Grant (response_type=token) REMOVIDO
 *  - Password Grant / ROPC (grant_type=password) REMOVIDO
 *  - Redirect URI com comparação EXATA de string
 *  - Rotação obrigatória de Refresh Token com detecção de reuso (revoga família inteira)
 *  - Resource Indicators (RFC 8707) amarrando o campo "aud" no JWT
 *  - Authorization Server Metadata (RFC 8414) e JWKS
 */
public final class OAuth21AuthorizationServer implements AutoCloseable {

    public record RegisteredClient(
            String clientId,
            String clientSecret, // null para cliente público
            Set<String> exactRedirectUris,
            Set<String> allowedScopes,
            Set<String> allowedGrantTypes
    ) {
        public boolean isConfidential() {
            return clientSecret != null && !clientSecret.isBlank();
        }
    }

    private record AuthCodeEntry(
            String code,
            String clientId,
            String redirectUri,
            String codeChallenge,
            String scope,
            String resource,
            String subject,
            Instant expiresAt
    ) {}

    private static final class RefreshTokenEntry {
        final String token;
        final String familyId;
        final String clientId;
        final String subject;
        final String scope;
        final String resource;
        volatile boolean used;

        RefreshTokenEntry(String token, String familyId, String clientId,
                          String subject, String scope, String resource) {
            this.token = token;
            this.familyId = familyId;
            this.clientId = clientId;
            this.subject = subject;
            this.scope = scope;
            this.resource = resource;
            this.used = false;
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();

    private final ObjectMapper mapper;
    private final JwtRsaSigner signer;
    private final LocalStackAuditPublisher audit;
    private final String issuerUri;
    private final String defaultAudience;
    private final HttpServer server;

    private final Map<String, RegisteredClient> clients = new ConcurrentHashMap<>();
    private final Map<String, AuthCodeEntry> authCodes = new ConcurrentHashMap<>();
    private final Map<String, RefreshTokenEntry> refreshTokens = new ConcurrentHashMap<>();
    private final Set<String> revokedFamilies = ConcurrentHashMap.newKeySet();

    public OAuth21AuthorizationServer(int port, String issuerUri, String defaultAudience,
                                      ObjectMapper mapper, JwtRsaSigner signer,
                                      LocalStackAuditPublisher audit) throws IOException {
        this.mapper = mapper;
        this.signer = signer;
        this.audit = audit;
        this.issuerUri = issuerUri;
        this.defaultAudience = defaultAudience;

        registerDefaultClients();

        this.server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        this.server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        this.server.createContext("/.well-known/oauth-authorization-server", this::handleMetadata);
        this.server.createContext("/.well-known/jwks.json", this::handleJwks);
        this.server.createContext("/oauth2/authorize", this::handleAuthorize);
        this.server.createContext("/oauth2/token", this::handleToken);
        this.server.createContext("/health", ex -> sendJson(ex, 200, Map.of("status", "UP", "service", "oauth21-auth-server")));
    }

    private void registerDefaultClients() {
        // Cliente público (SPA / Mobile) - sem secret, PKCE S256 obrigatório + Refresh Token Rotation
        clients.put("mobile-pkce-client", new RegisteredClient(
                "mobile-pkce-client",
                null,
                Set.of("https://app.empresa.com/callback", "http://127.0.0.1:3000/callback"),
                Set.of("openid", "orders:read", "orders:write"),
                Set.of("authorization_code", "refresh_token")
        ));

        // Cliente confidencial (BFF) - com secret E PKCE S256 obrigatório (OAuth 2.1!)
        clients.put("portal-bff-client", new RegisteredClient(
                "portal-bff-client",
                "bff-super-secret-lab-2026",
                Set.of("https://portal.empresa.com/login/oauth2/code/portal-bff"),
                Set.of("openid", "orders:read", "orders:write"),
                Set.of("authorization_code", "refresh_token", "client_credentials")
        ));
    }

    public void start() {
        server.start();
    }

    public int getPort() {
        return server.getAddress().getPort();
    }

    private void handleMetadata(HttpExchange ex) throws IOException {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", issuerUri);
        metadata.put("authorization_endpoint", issuerUri + "/oauth2/authorize");
        metadata.put("token_endpoint", issuerUri + "/oauth2/token");
        metadata.put("jwks_uri", issuerUri + "/.well-known/jwks.json");
        metadata.put("response_types_supported", List.of("code")); // Implicit ("token") ausente!
        metadata.put("grant_types_supported", List.of("authorization_code", "refresh_token", "client_credentials"));
        metadata.put("code_challenge_methods_supported", List.of("S256")); // "plain" ausente!
        metadata.put("oauth_version", "2.1-draft");
        sendJson(ex, 200, metadata);
    }

    private void handleJwks(HttpExchange ex) throws IOException {
        sendJson(ex, 200, signer.buildJwks());
    }

    private void handleAuthorize(HttpExchange ex) throws IOException {
        Map<String, String> params = parseQuery(ex.getRequestURI().getRawQuery());

        String responseType = params.get("response_type");
        String clientId = params.get("client_id");
        String redirectUri = params.get("redirect_uri");
        String codeChallenge = params.get("code_challenge");
        String codeChallengeMethod = params.get("code_challenge_method");
        String scope = params.getOrDefault("scope", "orders:read");
        String resource = params.getOrDefault("resource", defaultAudience);
        String state = params.get("state");

        // Regra OAuth 2.1 #1: Implicit Grant (response_type=token) banido
        if ("token".equals(responseType) || (responseType != null && responseType.contains("token"))) {
            audit.publish("IMPLICIT_GRANT_BLOCKED", "DENIED", Map.of("clientId", safe(clientId), "responseType", responseType));
            sendOAuthError(ex, 400, "unsupported_response_type",
                    "OAuth 2.1 removeu o Implicit Grant (response_type=token). Utilize response_type=code com PKCE S256.");
            return;
        }
        if (!"code".equals(responseType)) {
            sendOAuthError(ex, 400, "unsupported_response_type", "Apenas response_type=code é suportado no OAuth 2.1.");
            return;
        }

        RegisteredClient client = clients.get(clientId);
        if (client == null) {
            sendOAuthError(ex, 400, "invalid_client", "client_id desconhecido.");
            return;
        }

        // Regra OAuth 2.1 #2: Comparação EXATA de redirect_uri (sem wildcards ou prefixos)
        if (redirectUri == null || !client.exactRedirectUris().contains(redirectUri)) {
            audit.publish("REDIRECT_URI_MISMATCH", "DENIED", Map.of("clientId", clientId, "redirectUri", safe(redirectUri)));
            sendOAuthError(ex, 400, "invalid_request",
                    "redirect_uri rejeitada: OAuth 2.1 exige correspondência exata (exact string matching).");
            return;
        }

        // Regra OAuth 2.1 #3: PKCE obrigatório com S256 para TODOS os clientes (públicos e confidenciais)
        if (codeChallenge == null || codeChallenge.isBlank()) {
            audit.publish("PKCE_MISSING", "DENIED", Map.of("clientId", clientId));
            sendOAuthError(ex, 400, "invalid_request",
                    "code_challenge ausente: PKCE é obrigatório para todos os clientes no OAuth 2.1.");
            return;
        }
        if (!"S256".equals(codeChallengeMethod)) {
            audit.publish("PKCE_WEAK_METHOD", "DENIED", Map.of("clientId", clientId, "method", safe(codeChallengeMethod)));
            sendOAuthError(ex, 400, "invalid_request",
                    "code_challenge_method inválido: OAuth 2.1 exige S256 (método plain não é permitido).");
            return;
        }

        String code = randomToken(24);
        authCodes.put(code, new AuthCodeEntry(
                code, clientId, redirectUri, codeChallenge, scope, resource, "sergio.lopes@empresa.com",
                Instant.now().plusSeconds(120)
        ));

        audit.publish("AUTH_CODE_ISSUED", "ALLOWED", Map.of(
                "clientId", clientId,
                "resource", resource,
                "scope", scope
        ));

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("code", code);
        response.put("redirect_uri", redirectUri);
        if (state != null) {
            response.put("state", state);
        }
        sendJson(ex, 200, response);
    }

    private void handleToken(HttpExchange ex) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendOAuthError(ex, 405, "invalid_request", "Use HTTP POST no endpoint /oauth2/token.");
            return;
        }

        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> params = parseQuery(body);
        String grantType = params.get("grant_type");

        // Regra OAuth 2.1 #4: Password Grant (ROPC) banido
        if ("password".equals(grantType)) {
            audit.publish("ROPC_PASSWORD_GRANT_BLOCKED", "DENIED", Map.of("clientId", safe(params.get("client_id"))));
            sendOAuthError(ex, 400, "unsupported_grant_type",
                    "OAuth 2.1 removeu o Resource Owner Password Credentials (grant_type=password).");
            return;
        }

        switch (grantType == null ? "" : grantType) {
            case "authorization_code" -> handleAuthorizationCodeGrant(ex, params);
            case "refresh_token" -> handleRefreshTokenGrant(ex, params);
            case "client_credentials" -> handleClientCredentialsGrant(ex, params);
            default -> sendOAuthError(ex, 400, "unsupported_grant_type", "grant_type não suportado: " + grantType);
        }
    }

    private void handleAuthorizationCodeGrant(HttpExchange ex, Map<String, String> params) throws IOException {
        String code = params.get("code");
        String clientId = params.get("client_id");
        String redirectUri = params.get("redirect_uri");
        String codeVerifier = params.get("code_verifier");

        AuthCodeEntry entry = code == null ? null : authCodes.remove(code); // uso único!
        if (entry == null || Instant.now().isAfter(entry.expiresAt())) {
            sendOAuthError(ex, 400, "invalid_grant", "Authorization code inválido, expirado ou já utilizado.");
            return;
        }

        RegisteredClient client = clients.get(clientId);
        if (client == null || !entry.clientId().equals(clientId)) {
            sendOAuthError(ex, 400, "invalid_grant", "client_id não corresponde ao authorization code.");
            return;
        }
        if (client.isConfidential() && !client.clientSecret().equals(params.get("client_secret"))) {
            sendOAuthError(ex, 401, "invalid_client", "Autenticação do cliente confidencial falhou.");
            return;
        }
        if (!entry.redirectUri().equals(redirectUri)) {
            audit.publish("REDIRECT_URI_TOKEN_MISMATCH", "DENIED", Map.of("clientId", clientId));
            sendOAuthError(ex, 400, "invalid_grant", "redirect_uri não corresponde ao valor exato da autorização.");
            return;
        }
        if (!PkceGenerator.verifyS256(codeVerifier, entry.codeChallenge())) {
            audit.publish("PKCE_VERIFICATION_FAILED", "DENIED", Map.of("clientId", clientId));
            sendOAuthError(ex, 400, "invalid_grant",
                    "PKCE falhou: SHA256(code_verifier) não corresponde ao code_challenge registrado.");
            return;
        }

        String familyId = UUID.randomUUID().toString();
        String refreshToken = issueRefreshToken(familyId, clientId, entry.subject(), entry.scope(), entry.resource());
        String accessToken = issueAccessToken(entry.subject(), clientId, entry.scope(), entry.resource());

        audit.publish("TOKEN_ISSUED", "ALLOWED", Map.of(
                "grantType", "authorization_code",
                "clientId", clientId,
                "aud", entry.resource(),
                "familyId", familyId
        ));

        sendJson(ex, 200, Map.of(
                "access_token", accessToken,
                "token_type", "Bearer",
                "expires_in", 600,
                "refresh_token", refreshToken,
                "scope", entry.scope()
        ));
    }

    private void handleRefreshTokenGrant(HttpExchange ex, Map<String, String> params) throws IOException {
        String presentedToken = params.get("refresh_token");
        String clientId = params.get("client_id");

        RefreshTokenEntry entry = presentedToken == null ? null : refreshTokens.get(presentedToken);
        if (entry == null || !entry.clientId.equals(clientId)) {
            sendOAuthError(ex, 400, "invalid_grant", "Refresh token inválido.");
            return;
        }

        // Regra OAuth 2.1 #5: Detecção de Reuso -> se token já foi rotacionado, revoga TODA a família!
        if (entry.used || revokedFamilies.contains(entry.familyId)) {
            revokedFamilies.add(entry.familyId);
            audit.publish("REFRESH_TOKEN_REUSE_DETECTED", "REVOKED_FAMILY", Map.of(
                    "clientId", clientId,
                    "familyId", entry.familyId,
                    "subject", entry.subject
            ));
            sendOAuthError(ex, 400, "invalid_grant",
                    "ALERTA OAuth 2.1: Reuso de Refresh Token detectado! Toda a família de tokens foi revogada.");
            return;
        }

        synchronized (entry) {
            if (entry.used) {
                revokedFamilies.add(entry.familyId);
                sendOAuthError(ex, 400, "invalid_grant", "Reuso concorrente de Refresh Token detectado.");
                return;
            }
            entry.used = true;
        }

        String newRefreshToken = issueRefreshToken(entry.familyId, entry.clientId, entry.subject, entry.scope, entry.resource);
        String newAccessToken = issueAccessToken(entry.subject, entry.clientId, entry.scope, entry.resource);

        audit.publish("REFRESH_TOKEN_ROTATED", "ALLOWED", Map.of(
                "clientId", clientId,
                "familyId", entry.familyId
        ));

        sendJson(ex, 200, Map.of(
                "access_token", newAccessToken,
                "token_type", "Bearer",
                "expires_in", 600,
                "refresh_token", newRefreshToken,
                "scope", entry.scope
        ));
    }

    private void handleClientCredentialsGrant(HttpExchange ex, Map<String, String> params) throws IOException {
        String clientId = params.get("client_id");
        String clientSecret = params.get("client_secret");
        String scope = params.getOrDefault("scope", "orders:read");
        String resource = params.getOrDefault("resource", defaultAudience);

        RegisteredClient client = clients.get(clientId);
        if (client == null || !client.isConfidential() || !client.clientSecret().equals(clientSecret)) {
            sendOAuthError(ex, 401, "invalid_client", "Credenciais de cliente confidencial inválidas.");
            return;
        }
        if (!client.allowedGrantTypes().contains("client_credentials")) {
            sendOAuthError(ex, 400, "unauthorized_client", "Cliente não autorizado para client_credentials.");
            return;
        }

        String accessToken = issueAccessToken(clientId, clientId, scope, resource);
        audit.publish("TOKEN_ISSUED", "ALLOWED", Map.of(
                "grantType", "client_credentials",
                "clientId", clientId,
                "aud", resource
        ));

        sendJson(ex, 200, Map.of(
                "access_token", accessToken,
                "token_type", "Bearer",
                "expires_in", 300,
                "scope", scope
        ));
    }

    private String issueAccessToken(String subject, String clientId, String scope, String audience) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuerUri);
        claims.put("sub", subject);
        claims.put("client_id", clientId);
        claims.put("aud", List.of(audience));
        claims.put("scope", scope);
        claims.put("iat", now);
        claims.put("exp", now + 600);
        claims.put("jti", UUID.randomUUID().toString());
        return signer.sign(claims);
    }

    private String issueRefreshToken(String familyId, String clientId, String subject, String scope, String resource) {
        String token = "rt_" + randomToken(28);
        refreshTokens.put(token, new RefreshTokenEntry(token, familyId, clientId, subject, scope, resource));
        return token;
    }

    private void sendOAuthError(HttpExchange ex, int status, String error, String description) throws IOException {
        sendJson(ex, status, Map.of("error", error, "error_description", description));
    }

    private void sendJson(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = mapper.writeValueAsBytes(body);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    static Map<String, String> parseQuery(String raw) {
        Map<String, String> result = new HashMap<>();
        if (raw == null || raw.isBlank()) {
            return result;
        }
        for (String pair : raw.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                String key = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                String val = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
                result.put(key, val);
            }
        }
        return result;
    }

    private static String randomToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RANDOM.nextBytes(bytes);
        return B64_URL.encodeToString(bytes);
    }

    private static String safe(String v) {
        return v == null ? "<null>" : v;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
