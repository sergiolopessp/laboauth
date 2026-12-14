package br.com.empresa.oauth21;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

/**
 * Resource Server (API de Pedidos) com endurecimento OAuth 2.1:
 *  - PROÍBE explicitamente Bearer Tokens na query string (?access_token=...)
 *  - Aceita apenas header HTTP "Authorization: Bearer <jwt>"
 *  - Valida assinatura RS256, iss, exp, aud (contra Confused Deputy) e escopos granulares
 *  - Expõe RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource)
 */
public final class OAuth21ResourceServer implements AutoCloseable {

    private final ObjectMapper mapper;
    private final JwtRsaSigner signer;
    private final LocalStackAuditPublisher audit;
    private final String expectedIssuer;
    private final String expectedAudience;
    private final HttpServer server;

    public OAuth21ResourceServer(int port, String expectedIssuer, String expectedAudience,
                                 ObjectMapper mapper, JwtRsaSigner signer,
                                 LocalStackAuditPublisher audit) throws IOException {
        this.mapper = mapper;
        this.signer = signer;
        this.audit = audit;
        this.expectedIssuer = expectedIssuer;
        this.expectedAudience = expectedAudience;

        this.server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        this.server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        this.server.createContext("/.well-known/oauth-protected-resource", this::handleProtectedResourceMetadata);
        this.server.createContext("/api/v1/orders", this::handleOrders);
        this.server.createContext("/health", ex -> sendJson(ex, 200, Map.of("status", "UP", "service", "oauth21-resource-server")));
    }

    public void start() {
        server.start();
    }

    public int getPort() {
        return server.getAddress().getPort();
    }

    private void handleProtectedResourceMetadata(HttpExchange ex) throws IOException {
        // RFC 9728: descoberta padronizada (usada inclusive por clientes MCP e agentes de IA)
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("resource", expectedAudience);
        metadata.put("authorization_servers", List.of(expectedIssuer));
        metadata.put("scopes_supported", List.of("orders:read", "orders:write"));
        metadata.put("bearer_methods_supported", List.of("header")); // NUNCA query!
        sendJson(ex, 200, metadata);
    }

    private void handleOrders(HttpExchange ex) throws IOException {
        // Regra OAuth 2.1 #6: Proibir estritamente Bearer Token na query string
        Map<String, String> query = OAuth21AuthorizationServer.parseQuery(ex.getRequestURI().getRawQuery());
        if (query.containsKey("access_token")) {
            audit.publish("QUERY_STRING_TOKEN_BLOCKED", "DENIED", Map.of("path", ex.getRequestURI().getPath()));
            ex.getResponseHeaders().set("WWW-Authenticate", "Bearer error=\"invalid_request\"");
            sendJson(ex, 400, Map.of(
                    "error", "invalid_request",
                    "error_description", "OAuth 2.1 proíbe o envio de Bearer Tokens na query string (?access_token=). Use o header Authorization."
            ));
            return;
        }

        String authHeader = ex.getRequestHeaders().getFirst("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            ex.getResponseHeaders().set("WWW-Authenticate", "Bearer realm=\"orders-api\"");
            sendJson(ex, 401, Map.of("error", "unauthorized", "error_description", "Header Authorization: Bearer ausente."));
            return;
        }

        String token = authHeader.substring("Bearer ".length()).trim();
        Map<String, Object> claims;
        try {
            claims = signer.verifyAndParse(token, expectedIssuer, expectedAudience);
        } catch (SecurityException se) {
            audit.publish("TOKEN_VALIDATION_FAILED", "DENIED", Map.of("reason", se.getMessage()));
            ex.getResponseHeaders().set("WWW-Authenticate", "Bearer error=\"invalid_token\"");
            sendJson(ex, 401, Map.of("error", "invalid_token", "error_description", se.getMessage()));
            return;
        }

        String requiredScope = switch (ex.getRequestMethod().toUpperCase()) {
            case "GET" -> "orders:read";
            case "POST" -> "orders:write";
            default -> null;
        };

        if (requiredScope == null) {
            sendJson(ex, 405, Map.of("error", "method_not_allowed"));
            return;
        }

        String rawScopes = String.valueOf(claims.getOrDefault("scope", ""));
        Set<String> tokenScopes = Arrays.stream(rawScopes.split("\\s+"))
                .filter(s -> !s.isBlank())
                .collect(Collectors.toSet());

        if (!tokenScopes.contains(requiredScope)) {
            audit.publish("INSUFFICIENT_SCOPE", "DENIED", Map.of(
                    "subject", String.valueOf(claims.get("sub")),
                    "requiredScope", requiredScope,
                    "grantedScopes", rawScopes
            ));
            sendJson(ex, 403, Map.of(
                    "error", "insufficient_scope",
                    "error_description", "Escopo necessário: " + requiredScope
            ));
            return;
        }

        audit.publish("API_ACCESS_GRANTED", "ALLOWED", Map.of(
                "subject", String.valueOf(claims.get("sub")),
                "method", ex.getRequestMethod(),
                "scope", requiredScope
        ));

        sendJson(ex, 200, Map.of(
                "status", "authorized",
                "subject", claims.get("sub"),
                "audience", claims.get("aud"),
                "orders", List.of(
                        Map.of("id", "ORD-2026-001", "total", 1490.00, "status", "PAID"),
                        Map.of("id", "ORD-2026-002", "total", 325.50, "status", "SHIPPED")
                )
        ));
    }

    private void sendJson(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = mapper.writeValueAsBytes(body);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
