// Referência para projetos Spring Boot 4 / Spring Security 7 (Resource Server endurecido para OAuth 2.1)
package br.com.empresa.oauth21.springref;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;

import java.util.List;

@Configuration
public class ResourceServerSecurityConfig {

    @Value("${security.oauth2.issuer-uri}")
    private String issuerUri;

    @Value("${security.oauth2.expected-audience}")
    private String expectedAudience;

    @Bean
    public SecurityFilterChain apiSecurityFilterChain(HttpSecurity http) throws Exception {
        DefaultBearerTokenResolver strictResolver = new DefaultBearerTokenResolver();
        strictResolver.setAllowUriQueryParameter(false);     // OAuth 2.1: NUNCA aceitar ?access_token=
        strictResolver.setAllowFormEncodedBodyParameter(false);

        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/v1/orders/**")
                    .hasAuthority("SCOPE_orders:read")
                .requestMatchers(HttpMethod.POST, "/api/v1/orders/**")
                    .hasAuthority("SCOPE_orders:write")
                .anyRequest().denyAll() // Postura Default-Deny
            )
            .oauth2ResourceServer(oauth2 -> oauth2
                .bearerTokenResolver(strictResolver)
                .jwt(jwt -> jwt.decoder(jwtDecoder()))
            );

        return http.build();
    }

    @Bean
    public JwtDecoder jwtDecoder() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withIssuerLocation(issuerUri).build();

        OAuth2TokenValidator<Jwt> defaultWithIssuer = JwtValidators.createDefaultWithIssuer(issuerUri);
        OAuth2TokenValidator<Jwt> audienceValidator = new JwtClaimValidator<List<String>>(
                "aud",
                audiences -> audiences != null && audiences.contains(expectedAudience)
        );

        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(defaultWithIssuer, audienceValidator));
        return decoder;
    }
}
