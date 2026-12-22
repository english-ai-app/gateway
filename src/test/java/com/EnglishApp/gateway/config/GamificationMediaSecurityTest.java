package com.EnglishApp.gateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.WebFilterChainProxy;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.reactive.server.WebTestClient;

class GamificationMediaSecurityTest {
    @Test
    void anonymousImageReadsAreAllowedWhileWritesAndAdminApisStayProtected() {
        SecurityConfig configuration = new SecurityConfig();
        ReflectionTestUtils.setField(configuration, "jwkUri", "http://localhost:1/jwks.json");
        ReflectionTestUtils.setField(configuration, "issuer", "test");
        var security = configuration.springSecurityFilterChain(ServerHttpSecurity.http(), false);
        WebTestClient http = WebTestClient.bindToWebHandler(exchange -> {
            exchange.getResponse().setStatusCode(HttpStatus.OK);
            return exchange.getResponse().setComplete();
        }).webFilter(new WebFilterChainProxy(security)).build();

        http.get().uri("/api/gamification/media/images/5e980d99-a38d-49c2-a8b1-14d3a24b603e.jpg")
                .exchange().expectStatus().isOk();
        http.post().uri("/api/gamification/media/images/image.jpg").exchange().expectStatus().isUnauthorized();
        http.post().uri("/api/gamification/admin/media/upload").exchange().expectStatus().isUnauthorized();
        http.get().uri("/api/gamification/admin/quests").exchange().expectStatus().isUnauthorized();
    }
}
