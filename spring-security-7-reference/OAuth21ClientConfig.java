// Referência para projetos Spring Boot 4 / Spring Security 7 (Spring Authorization Server integrado)
package br.com.empresa.oauth21.springref;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.UUID;

@Configuration
public class OAuth21ClientConfig {

    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient bffClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("portal-bff-client")
                // Cliente confidencial (BFF) autenticado no back-channel
                .clientSecret("{bcrypt}$2a$10$EXEMPLO_SUBSTITUA_POR_HASH_REAL")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                // OAuth 2.1: Redirect URI EXATA (sem wildcards!)
                .redirectUri("https://portal.empresa.com/login/oauth2/code/portal-bff")
                .scope("openid")
                .scope("orders:read")
                .scope("orders:write")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)            // PKCE obrigatório (padrão no Spring Security 7)
                        .requireAuthorizationConsent(true)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(10)) // Vida curta
                        .refreshTokenTimeToLive(Duration.ofHours(8))
                        .reuseRefreshTokens(false)        // Rotação obrigatória de Refresh Token
                        .build())
                .build();

        return new InMemoryRegisteredClientRepository(bffClient);
    }
}
