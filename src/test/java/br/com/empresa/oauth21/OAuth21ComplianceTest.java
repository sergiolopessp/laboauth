package br.com.empresa.oauth21;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class OAuth21ComplianceTest {

    private static final String ISSUER = "http://localhost:9000";
    private static final String AUDIENCE = "https://orders.api.empresa.com";
    private static final String REDIRECT_URI = "https://app.empresa.com/callback";

    private ObjectMapper mapper;
    private HttpClient http;
    private OAuth21AuthorizationServer authServer;
    private OAuth21ResourceServer resourceServer;
    private String authBaseUrl;
    private String apiBaseUrl;

    @BeforeEach
    void setUp() throws Exception {
        mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        http = HttpClient.newHttpClient();
        JwtRsaSigner signer = new JwtRsaSigner(mapper);
        LocalStackAuditPublisher audit = LocalStackAuditPublisher.noop(mapper);

        authServer = new OAuth21AuthorizationServer(0, ISSUER, AUDIENCE, mapper, signer, audit);
        resourceServer = new OAuth21ResourceServer(0, ISSUER, AUDIENCE, mapper, signer, audit);
        authServer.start();
        resourceServer.start();

        authBaseUrl = "http://127.0.0.1:" + authServer.getPort();
        apiBaseUrl = "http://127.0.0.1:" + resourceServer.getPort();
    }

    @AfterEach
    void tearDown() {
        resourceServer.close();
        authServer.close();
    }

    @Test
    @DisplayName("1. PKCE S256: fluxo Authorization Code completo + acesso à API com header Authorization")
    void shouldCompleteFullOAuth21PkceFlowAndAccessProtectedApi() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();

        String authorizeUrl = authBaseUrl + "/oauth2/authorize"
                + "?response_type=code"
                + "&client_id=mobile-pkce-client"
                + "&redirect_uri=" + enc(REDIRECT_URI)
                + "&code_challenge=" + enc(pkce.codeChallenge())
                + "&code_challenge_method=S256"
                + "&scope=" + enc("orders:read")
                + "&resource=" + enc(AUDIENCE)
                + "&state=xyz123";

        HttpResponse<String> authRes = get(authorizeUrl, null);
        assertEquals(200, authRes.statusCode());
        Map<String, Object> authBody = json(authRes.body());
        String code = (String) authBody.get("code");
        assertNotNull(code);

        String form = "grant_type=authorization_code"
                + "&client_id=mobile-pkce-client"
                + "&code=" + enc(code)
                + "&redirect_uri=" + enc(REDIRECT_URI)
                + "&code_verifier=" + enc(pkce.codeVerifier());

        HttpResponse<String> tokenRes = postForm(authBaseUrl + "/oauth2/token", form);
        assertEquals(200, tokenRes.statusCode());
        Map<String, Object> tokenBody = json(tokenRes.body());
        String accessToken = (String) tokenBody.get("access_token");
        assertNotNull(accessToken);
        assertNotNull(tokenBody.get("refresh_token"));

        HttpResponse<String> apiRes = get(apiBaseUrl + "/api/v1/orders", "Bearer " + accessToken);
        assertEquals(200, apiRes.statusCode());
        assertTrue(apiRes.body().contains("ORD-2026-001"));
    }

    @Test
    @DisplayName("2. Implicit Grant (response_type=token) deve ser rejeitado no OAuth 2.1")
    void shouldRejectImplicitGrant() throws Exception {
        String url = authBaseUrl + "/oauth2/authorize"
                + "?response_type=token"
                + "&client_id=mobile-pkce-client"
                + "&redirect_uri=" + enc(REDIRECT_URI);

        HttpResponse<String> res = get(url, null);
        assertEquals(400, res.statusCode());
        assertEquals("unsupported_response_type", json(res.body()).get("error"));
    }

    @Test
    @DisplayName("3. Password Grant / ROPC (grant_type=password) deve ser rejeitado no OAuth 2.1")
    void shouldRejectPasswordGrant() throws Exception {
        String form = "grant_type=password&client_id=mobile-pkce-client&username=alice&password=123";
        HttpResponse<String> res = postForm(authBaseUrl + "/oauth2/token", form);
        assertEquals(400, res.statusCode());
        assertEquals("unsupported_grant_type", json(res.body()).get("error"));
    }

    @Test
    @DisplayName("4. PKCE obrigatório mesmo para cliente confidencial (BFF) e método plain bloqueado")
    void shouldRequirePkceS256EvenForConfidentialClient() throws Exception {
        // Sem PKCE -> bloqueado
        String withoutPkce = authBaseUrl + "/oauth2/authorize"
                + "?response_type=code"
                + "&client_id=portal-bff-client"
                + "&redirect_uri=" + enc("https://portal.empresa.com/login/oauth2/code/portal-bff");
        assertEquals(400, get(withoutPkce, null).statusCode());

        // Com PKCE método plain -> bloqueado
        String plainPkce = withoutPkce + "&code_challenge=abc123&code_challenge_method=plain";
        HttpResponse<String> res = get(plainPkce, null);
        assertEquals(400, res.statusCode());
        assertTrue(res.body().contains("S256"));
    }

    @Test
    @DisplayName("5. Código roubado com code_verifier errado deve falhar no endpoint /token")
    void shouldRejectStolenAuthCodeWithWrongVerifier() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();
        String code = obtainCode("mobile-pkce-client", REDIRECT_URI, pkce.codeChallenge(), "orders:read", AUDIENCE);

        String wrongVerifier = PkceGenerator.generate().codeVerifier();
        String form = "grant_type=authorization_code"
                + "&client_id=mobile-pkce-client"
                + "&code=" + enc(code)
                + "&redirect_uri=" + enc(REDIRECT_URI)
                + "&code_verifier=" + enc(wrongVerifier);

        HttpResponse<String> res = postForm(authBaseUrl + "/oauth2/token", form);
        assertEquals(400, res.statusCode());
        assertEquals("invalid_grant", json(res.body()).get("error"));
    }

    @Test
    @DisplayName("6. Redirect URI com prefixo/wildcard/parâmetro extra deve ser rejeitada (exact match)")
    void shouldEnforceExactRedirectUriMatching() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();
        String maliciousRedirect = "https://app.empresa.com/callback/extra";

        String url = authBaseUrl + "/oauth2/authorize"
                + "?response_type=code"
                + "&client_id=mobile-pkce-client"
                + "&redirect_uri=" + enc(maliciousRedirect)
                + "&code_challenge=" + enc(pkce.codeChallenge())
                + "&code_challenge_method=S256";

        HttpResponse<String> res = get(url, null);
        assertEquals(400, res.statusCode());
        assertEquals("invalid_request", json(res.body()).get("error"));
    }

    @Test
    @DisplayName("7. Bearer Token na Query String (?access_token=) deve ser proibido")
    void shouldRejectBearerTokenInQueryString() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();
        String code = obtainCode("mobile-pkce-client", REDIRECT_URI, pkce.codeChallenge(), "orders:read", AUDIENCE);
        Map<String, Object> tokens = exchangeCode("mobile-pkce-client", REDIRECT_URI, code, pkce.codeVerifier());
        String accessToken = (String) tokens.get("access_token");

        HttpResponse<String> res = get(apiBaseUrl + "/api/v1/orders?access_token=" + enc(accessToken), null);
        assertEquals(400, res.statusCode());
        assertTrue(res.body().contains("query string"));
    }

    @Test
    @DisplayName("8. Refresh Token Rotation + Reuse Detection: reuso revoga toda a família de tokens")
    void shouldRotateRefreshTokenAndRevokeFamilyOnReuse() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();
        String code = obtainCode("mobile-pkce-client", REDIRECT_URI, pkce.codeChallenge(), "orders:read", AUDIENCE);
        Map<String, Object> initialTokens = exchangeCode("mobile-pkce-client", REDIRECT_URI, code, pkce.codeVerifier());
        String rt1 = (String) initialTokens.get("refresh_token");

        // Primeira rotação legítima: rt1 -> rt2
        HttpResponse<String> rot1 = postForm(authBaseUrl + "/oauth2/token",
                "grant_type=refresh_token&client_id=mobile-pkce-client&refresh_token=" + enc(rt1));
        assertEquals(200, rot1.statusCode());
        String rt2 = (String) json(rot1.body()).get("refresh_token");
        assertNotEquals(rt1, rt2);

        // Atacante tenta reutilizar rt1 (já rotacionado) -> ALERTA e revogação da família!
        HttpResponse<String> replay = postForm(authBaseUrl + "/oauth2/token",
                "grant_type=refresh_token&client_id=mobile-pkce-client&refresh_token=" + enc(rt1));
        assertEquals(400, replay.statusCode());
        assertTrue(replay.body().contains("revogada"));

        // Agora até o rt2 legítimo foi invalidado pela revogação da família!
        HttpResponse<String> afterRevocation = postForm(authBaseUrl + "/oauth2/token",
                "grant_type=refresh_token&client_id=mobile-pkce-client&refresh_token=" + enc(rt2));
        assertEquals(400, afterRevocation.statusCode());
    }

    @Test
    @DisplayName("9. RFC 8707 Audience binding: token emitido para outra API é rejeitado (anti-Confused Deputy)")
    void shouldRejectTokenIssuedForDifferentAudience() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();
        String otherApi = "https://billing.api.empresa.com";
        String code = obtainCode("mobile-pkce-client", REDIRECT_URI, pkce.codeChallenge(), "orders:read", otherApi);
        Map<String, Object> tokens = exchangeCode("mobile-pkce-client", REDIRECT_URI, code, pkce.codeVerifier());
        String wrongAudienceToken = (String) tokens.get("access_token");

        HttpResponse<String> res = get(apiBaseUrl + "/api/v1/orders", "Bearer " + wrongAudienceToken);
        assertEquals(401, res.statusCode());
        assertTrue(res.body().contains("Audience"));
    }

    @Test
    @DisplayName("10. Escopo granular: token apenas com orders:read não pode fazer POST /api/v1/orders")
    void shouldEnforceGranularScopes() throws Exception {
        PkceGenerator.PkcePair pkce = PkceGenerator.generate();
        String code = obtainCode("mobile-pkce-client", REDIRECT_URI, pkce.codeChallenge(), "orders:read", AUDIENCE);
        Map<String, Object> tokens = exchangeCode("mobile-pkce-client", REDIRECT_URI, code, pkce.codeVerifier());
        String readOnlyToken = (String) tokens.get("access_token");

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(apiBaseUrl + "/api/v1/orders"))
                .header("Authorization", "Bearer " + readOnlyToken)
                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                .build();

        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
        assertEquals(403, res.statusCode());
        assertEquals("insufficient_scope", json(res.body()).get("error"));
    }

    // --- Helpers ---

    private String obtainCode(String clientId, String redirectUri, String challenge, String scope, String resource) throws Exception {
        String url = authBaseUrl + "/oauth2/authorize"
                + "?response_type=code"
                + "&client_id=" + enc(clientId)
                + "&redirect_uri=" + enc(redirectUri)
                + "&code_challenge=" + enc(challenge)
                + "&code_challenge_method=S256"
                + "&scope=" + enc(scope)
                + "&resource=" + enc(resource);
        HttpResponse<String> res = get(url, null);
        assertEquals(200, res.statusCode(), "Falha ao emitir code: " + res.body());
        return (String) json(res.body()).get("code");
    }

    private Map<String, Object> exchangeCode(String clientId, String redirectUri, String code, String verifier) throws Exception {
        String form = "grant_type=authorization_code"
                + "&client_id=" + enc(clientId)
                + "&code=" + enc(code)
                + "&redirect_uri=" + enc(redirectUri)
                + "&code_verifier=" + enc(verifier);
        HttpResponse<String> res = postForm(authBaseUrl + "/oauth2/token", form);
        assertEquals(200, res.statusCode(), "Falha ao trocar code por token: " + res.body());
        return json(res.body());
    }

    private HttpResponse<String> get(String url, String authHeader) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(url)).GET();
        if (authHeader != null) {
            builder.header("Authorization", authHeader);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> postForm(String url, String formBody) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(formBody))
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private Map<String, Object> json(String body) throws Exception {
        return mapper.readValue(body, new TypeReference<>() {});
    }

    private static String enc(String v) {
        return URLEncoder.encode(v, StandardCharsets.UTF_8);
    }
}
