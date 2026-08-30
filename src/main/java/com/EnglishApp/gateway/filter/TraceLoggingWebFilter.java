package com.EnglishApp.gateway.filter;

import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

@Slf4j
@Component
public class TraceLoggingWebFilter implements WebFilter, Ordered {
    private static final String TRACE_ID_HEADER = "X-B3-TraceId";
    private static final String SPAN_ID_HEADER = "X-B3-SpanId";
    private static final SecureRandom RANDOM = new SecureRandom();

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        Instant start = Instant.now();
        ServerHttpRequest request = exchange.getRequest();
        String traceId = firstHeaderOrNew(request, TRACE_ID_HEADER, 16);
        String spanId = firstHeaderOrNew(request, SPAN_ID_HEADER, 8);

        exchange.getResponse().getHeaders().set(TRACE_ID_HEADER, traceId);
        exchange.getResponse().getHeaders().set(SPAN_ID_HEADER, spanId);

        return chain.filter(exchange)
                .doOnEach(signal -> {
                    MDC.put("traceId", traceId);
                    MDC.put("spanId", spanId);
                })
                .doFinally(signalType -> {
                    long durationMs = Duration.between(start, Instant.now()).toMillis();
                    Integer status = exchange.getResponse().getStatusCode() == null
                            ? null
                            : exchange.getResponse().getStatusCode().value();
                    log.info("gateway_request method={} path={} status={} durationMs={} traceId={}",
                            request.getMethod(), request.getURI().getPath(), status, durationMs, traceId);
                    MDC.clear();
                });
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    private String firstHeaderOrNew(ServerHttpRequest request, String headerName, int bytes) {
        String header = request.getHeaders().getFirst(headerName);
        if (header != null && !header.isBlank()) {
            return header;
        }
        byte[] value = new byte[bytes];
        RANDOM.nextBytes(value);
        return HexFormat.of().formatHex(value);
    }
}
