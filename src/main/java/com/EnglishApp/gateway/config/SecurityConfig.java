package com.EnglishApp.gateway.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {
    private static final String[] AUTH_WHITELIST = {
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/verify-email",
            "/api/auth/resend-otp",
            "/api/auth/refresh",
            "/.well-known/jwks.json",
            "/actuator/health",
            "/actuator/info"
    };

    @Value("${spring.security.oauth2.resourceserver.jwk.jwk-set-uri}")
    private String jwkUri;

    @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri:auth-service}")
    private String issuer;

    @Bean
    SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http, @Value("${app.security.oauth-client-registration.allow-anonymous:false}") boolean allowAnonymousOAuthClientCreation) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .cors(cors -> cors.configurationSource(corsConfiguration()))
                .authorizeExchange(exchange -> {
                    exchange.pathMatchers(HttpMethod.OPTIONS, "/**").permitAll();
                    exchange.pathMatchers(AUTH_WHITELIST).permitAll();
                    if (allowAnonymousOAuthClientCreation) {
                        exchange.pathMatchers(HttpMethod.POST, "/api/auth/oauth-clients").permitAll();
                    }
                    exchange.pathMatchers(HttpMethod.GET, "/api/learning/media/**").permitAll();
                    exchange.pathMatchers(HttpMethod.GET, "/api/content/media/**").permitAll();
                    exchange.anyExchange().authenticated();
                })
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.jwtDecoder(jwtDecoder())))
                .build();
    }

    @Bean
    CorsConfigurationSource corsConfiguration() {
        CorsConfiguration corsConfig = new CorsConfiguration();
        corsConfig.applyPermitDefaultValues();
        corsConfig.addAllowedOriginPattern("*");

        corsConfig.addAllowedMethod(HttpMethod.PUT);
        corsConfig.addAllowedMethod(HttpMethod.POST);
        corsConfig.addAllowedMethod(HttpMethod.GET);
        corsConfig.addAllowedMethod(HttpMethod.OPTIONS);
        corsConfig.addAllowedMethod(HttpMethod.DELETE);

        corsConfig.addAllowedHeader(HttpHeaders.ORIGIN);
        corsConfig.addAllowedHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN);
        corsConfig.addAllowedHeader(HttpHeaders.AUTHORIZATION);
        corsConfig.addAllowedHeader(HttpHeaders.CONTENT_TYPE);
        corsConfig.addAllowedHeader(HttpHeaders.ACCEPT_LANGUAGE);
        corsConfig.addAllowedHeader("X-Requested-With");
        corsConfig.addAllowedHeader("X-Tenant");
        corsConfig.addAllowedHeader("X-System-Type");
        corsConfig.addAllowedHeader("X-B3-TraceId");
        corsConfig.addAllowedHeader("X-B3-SpanId");
        corsConfig.addExposedHeader("X-B3-TraceId");

        corsConfig.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source =
                new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", corsConfig);
        return source;
    }

    @Bean
    public ReactiveJwtDecoder jwtDecoder() {
        NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder.withJwkSetUri(jwkUri).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(issuer));
        return decoder;
    }
}
