package br.com.empresa.oauth21;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Ponto de entrada do laboratório OAuth 2.1 em Java 25.
 * Sobe o Authorization Server (porta 9000) e o Resource Server (porta 8081)
 * publicando trilha de auditoria no LocalStack (CloudWatch Logs).
 */
public final class OAuth21LabApplication {

    private static final Logger LOG = LoggerFactory.getLogger(OAuth21LabApplication.class);

    public static void main(String[] args) throws Exception {
        int authPort = Integer.parseInt(env("AUTH_SERVER_PORT", "9000"));
        int apiPort = Integer.parseInt(env("RESOURCE_SERVER_PORT", "8081"));
        String issuerUri = env("OAUTH2_ISSUER_URI", "http://localhost:" + authPort);
        String audience = env("OAUTH2_EXPECTED_AUDIENCE", "https://orders.api.empresa.com");
        String localstackEndpoint = env("LOCALSTACK_ENDPOINT", "http://localhost:4566");
        String awsRegion = env("AWS_REGION", "us-east-1");
        String logGroup = env("AUDIT_LOG_GROUP", "/secops/oauth21/compliance-audit");
        String logStream = env("AUDIT_LOG_STREAM", "oauth21-lab-01");

        ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
        JwtRsaSigner signer = new JwtRsaSigner(mapper);
        LocalStackAuditPublisher audit = new LocalStackAuditPublisher(
                mapper, localstackEndpoint, awsRegion, logGroup, logStream
        );

        OAuth21AuthorizationServer authServer = new OAuth21AuthorizationServer(
                authPort, issuerUri, audience, mapper, signer, audit
        );
        OAuth21ResourceServer resourceServer = new OAuth21ResourceServer(
                apiPort, issuerUri, audience, mapper, signer, audit
        );

        authServer.start();
        resourceServer.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("Encerrando servidores do laboratório OAuth 2.1...");
            resourceServer.close();
            authServer.close();
            audit.close();
        }));

        LOG.info("=================================================================");
        LOG.info("OAuth 2.1 Compliance Lab iniciado com sucesso!");
        LOG.info("  Authorization Server: http://localhost:{} (Metadata: /.well-known/oauth-authorization-server)", authPort);
        LOG.info("  Resource Server:      http://localhost:{} (Orders:   /api/v1/orders)", apiPort);
        LOG.info("  Expected Audience:    {}", audience);
        LOG.info("  LocalStack Audit:     {} ({}/{})", localstackEndpoint, logGroup, logStream);
        LOG.info("=================================================================");

        Thread.currentThread().join();
    }

    private static String env(String key, String fallback) {
        String value = System.getenv(key);
        return (value == null || value.isBlank()) ? fallback : value;
    }
}
