package br.com.empresa.oauth21;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.InputLogEvent;
import software.amazon.awssdk.services.cloudwatchlogs.model.PutLogEventsRequest;

import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Publica eventos estruturados de segurança OAuth 2.1 no CloudWatch Logs do LocalStack
 * via AWS SDK v2 (sem dependência de awslocal). Caso o LocalStack não esteja ativo,
 * registra os eventos em JSON estruturado no log da aplicação sem interromper o fluxo.
 */
public final class LocalStackAuditPublisher implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(LocalStackAuditPublisher.class);

    private final ObjectMapper mapper;
    private final String logGroup;
    private final String logStream;
    private final CloudWatchLogsClient logsClient;

    public LocalStackAuditPublisher(ObjectMapper mapper, String endpointUrl, String region,
                                    String logGroup, String logStream) {
        this.mapper = mapper;
        this.logGroup = logGroup;
        this.logStream = logStream;
        if (endpointUrl != null && !endpointUrl.isBlank()) {
            this.logsClient = CloudWatchLogsClient.builder()
                    .endpointOverride(URI.create(endpointUrl))
                    .region(Region.of(region))
                    .credentialsProvider(StaticCredentialsProvider.create(
                            AwsBasicCredentials.create("test", "test")))
                    .build();
        } else {
            this.logsClient = null;
        }
    }

    public static LocalStackAuditPublisher noop(ObjectMapper mapper) {
        return new LocalStackAuditPublisher(mapper, null, "us-east-1", "", "");
    }

    public void publish(String eventType, String status, Map<String, Object> details) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("timestamp", Instant.now().toString());
        payload.put("eventType", eventType);
        payload.put("resultStatus", status);
        payload.putAll(details);

        try {
            String json = mapper.writeValueAsString(payload);
            LOG.info("[AUDIT-OAUTH21] {}", json);

            if (logsClient != null) {
                logsClient.putLogEvents(PutLogEventsRequest.builder()
                        .logGroupName(logGroup)
                        .logStreamName(logStream)
                        .logEvents(List.of(InputLogEvent.builder()
                                .timestamp(System.currentTimeMillis())
                                .message(json)
                                .build()))
                        .build());
            }
        } catch (Exception e) {
            LOG.debug("LocalStack CloudWatch indisponível para auditoria remota ({}): {}", eventType, e.getMessage());
        }
    }

    @Override
    public void close() {
        if (logsClient != null) {
            logsClient.close();
        }
    }
}
