package com.EnglishApp.gateway.filter;

import com.EnglishApp.gateway.domain.dto.ActionUserDTO;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.Optional;

@Component
public class ActionUserGatewayFilter implements GlobalFilter, Ordered {
    private static final String ACTION_USER_HEADER = "X-Action-User";
    private static final String ACTION_USER_CLAIM = "actionUser";

    private final ObjectMapper objectMapper;

    public ActionUserGatewayFilter(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest sanitizedRequest = exchange.getRequest().mutate()
                .headers(headers -> headers.remove(ACTION_USER_HEADER))
                .build();
        ServerWebExchange sanitizedExchange = exchange.mutate()
                .request(sanitizedRequest)
                .build();

        return sanitizedExchange.getPrincipal()
                .map(principal -> principal instanceof JwtAuthenticationToken authentication
                        ? Optional.of(authentication)
                        : Optional.<JwtAuthenticationToken>empty())
                .defaultIfEmpty(Optional.empty())
                .flatMap(authentication -> authentication
                        .map(value -> forwardWithActor(sanitizedExchange, chain, value))
                        .orElseGet(() -> chain.filter(sanitizedExchange)));
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    private Mono<Void> forwardWithActor(ServerWebExchange exchange, GatewayFilterChain chain, JwtAuthenticationToken authentication) {
        try {
            ActionUserDTO actionUser = toActionUser(authentication);
            String serializedActor = objectMapper.writeValueAsString(actionUser);
            ServerHttpRequest request = exchange.getRequest().mutate()
                    .headers(headers -> headers.set(ACTION_USER_HEADER, serializedActor))
                    .build();
            return chain.filter(exchange.mutate().request(request).build());
        } catch (JsonProcessingException exception) {
            return Mono.error(new IllegalStateException("Unable to serialize authenticated actor", exception));
        }
    }

    private ActionUserDTO toActionUser(JwtAuthenticationToken authentication) {
        Map<String, Object> claims = authentication.getToken().getClaims();
        Map<?, ?> actorClaims = claims.get(ACTION_USER_CLAIM) instanceof Map<?, ?> map ? map : Map.of();

        Object userIdClaim = claims.get("userId");
        if (!(userIdClaim instanceof Number userId)) {
            throw new IllegalStateException("Authenticated JWT is missing a valid userId claim");
        }

        Object rolesClaim = claims.get("roles");
        List<String> roles = rolesClaim instanceof List<?> roleList
                ? roleList.stream().map(String::valueOf).toList()
                : List.of();

        return new ActionUserDTO(
                userId.longValue(),
                authentication.getToken().getSubject(),
                roles,
                stringClaim(actorClaims.get("staffCode")),
                stringClaim(actorClaims.get("ipAddress")),
                stringClaim(actorClaims.get("systemType")),
                stringClaim(claims.get("tenant"))
        );
    }

    private String stringClaim(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}
