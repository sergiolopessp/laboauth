# OAuth 2.1 Compliance Lab — Java 25, Docker e LocalStack

Laboratório prático que acompanha o artigo **"OAuth 2.1 vs. OAuth 2.0: O Que Realmente Mudou, o Que Evoluiu com RFC 9700, BFF, DPoP e IA, e Como Aplicar na Prática com Java, Docker e LocalStack"**.

Todos os scripts deste laboratório utilizam o **AWS CLI oficial** com `--endpoint-url` apontando diretamente para o LocalStack (sem dependência de wrappers legados).

---

## O Que Este Laboratório Demonstra na Prática

1. **PKCE obrigatório com `S256`** (`PkceGenerator.java`) para clientes públicos **e** confidenciais, bloqueando o método `plain`.
2. **Remoção total do Implicit Grant** (`response_type=token` -> `400 unsupported_response_type`).
3. **Remoção total do Password Grant / ROPC** (`grant_type=password` -> `400 unsupported_grant_type`).
4. **Redirect URIs com correspondência exata** (*exact string matching*), bloqueando prefixos e *open redirects*.
5. **Rotação de Refresh Tokens + Detecção de Reuso**: reutilizar um refresh token já rotacionado dispara alerta e revoga toda a família de tokens daquela sessão.
6. **Proibição de Bearer Tokens na Query String** (`?access_token=...` -> `400 invalid_request`), aceitando apenas o header `Authorization: Bearer`.
7. **Proteção contra *Confused Deputy* (RFC 8707)**: validação estrita de `aud` (*Audience*), `iss`, `exp`, assinatura RS256 e escopos granulares (`orders:read` / `orders:write`).
8. **Descoberta Padronizada**: RFC 8414 (`/.well-known/oauth-authorization-server`), JWKS (`/.well-known/jwks.json`) e RFC 9728 (`/.well-known/oauth-protected-resource`).
9. **Auditoria no LocalStack (CloudWatch Logs)** + exemplos de referência para **Spring Security 7** em `spring-security-7-reference/`.

---

## Estrutura do Projeto

```text
oauth21-java-docker-localstack/
├── pom.xml
├── Dockerfile                              # Multi-stage Java 25 Alpine endurecido (non-root UID 10001)
├── docker-compose.yml                      # LocalStack + Keycloak + OAuth 2.1 Java Lab (bind 127.0.0.1)
├── .env.example
├── scripts/
│   ├── init-localstack.sh                  # Provisiona CloudWatch Logs + Metric Filter via aws --endpoint-url
│   ├── setup-cognito-apigw-localstack.sh   # Provisiona Cognito (somente code/PKCE) + API Gateway V2 JWT Authorizer
│   └── run-scenarios.sh                    # Executa 8 cenários reais de ataque e conformidade via curl + AWS CLI
├── spring-security-7-reference/
│   ├── OAuth21ClientConfig.java            # Referência Spring Security 7 (Authorization Server integrado)
│   └── ResourceServerSecurityConfig.java   # Referência Spring Security 7 (Resource Server + aud + sem query string)
└── src/
    ├── main/java/br/com/empresa/oauth21/
    │   ├── PkceGenerator.java
    │   ├── JwtRsaSigner.java
    │   ├── LocalStackAuditPublisher.java
    │   ├── OAuth21AuthorizationServer.java
    │   ├── OAuth21ResourceServer.java
    │   └── OAuth21LabApplication.java
    └── test/java/br/com/empresa/oauth21/
        └── OAuth21ComplianceTest.java      # 10 testes JUnit 5 cobrindo todas as regras OAuth 2.1
```

---

## Como Executar

### Opção 1 — Rodar a Suíte Automatizada de 10 Testes OAuth 2.1 (Sem Docker)
```bash
mvn test
```

### Opção 2 — Testar o Gerador de PKCE (`S256`) em Java Puro
```bash
mvn -q compile exec:java -Dexec.mainClass=br.com.empresa.oauth21.PkceGenerator
```
*(Ou diretamente via `java -cp target/classes br.com.empresa.oauth21.PkceGenerator` após `mvn compile`.)*

### Opção 3 — Subir o Ambiente Completo com Docker + LocalStack + Keycloak
```bash
cp .env.example .env
docker compose up -d --build
```

Com os containers saudáveis, rode os 8 cenários ao vivo (incluindo tentativas de Implicit, ROPC, Open Redirect, token na query string, rotação de refresh token com ataque de replay e consulta dos eventos de auditoria no LocalStack):
```bash
./scripts/run-scenarios.sh
```

### Opção 4 — Provisionar Cognito + API Gateway V2 (JWT Authorizer) no LocalStack com AWS CLI Oficial
```bash
./scripts/setup-cognito-apigw-localstack.sh
```
> **Nota:** o serviço `cognito-idp` completo requer LocalStack Pro/Team (`LOCALSTACK_IMAGE=localstack/localstack-pro:latest` + `LOCALSTACK_AUTH_TOKEN`). No LocalStack Community, você pode apontar o `Issuer` do JWT Authorizer diretamente para o container `keycloak` em `http://keycloak:8080`.

### Encerrando o Ambiente
```bash
docker compose down -v
```
