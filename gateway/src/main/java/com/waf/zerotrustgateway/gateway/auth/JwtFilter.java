package com.waf.zerotrustgateway.gateway.auth;

import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.gateway.filter.GatewayAttributes;
import com.waf.zerotrustgateway.gateway.filter.SecurityEventFactory;
import com.waf.zerotrustgateway.gateway.filter.WafBlocking;
import java.util.List;
import java.util.Map;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Requires a valid bearer token on routes configured under {@code waf.jwt.<route-id>}. The
 * verified subject and scopes are passed to the backend as {@code X-Auth-Subject} and
 * {@code X-Auth-Scopes}; the client can never set those headers itself.
 */
public final class JwtFilter implements GlobalFilter, Ordered {

    public static final String SUBJECT_HEADER = "X-Auth-Subject";
    public static final String SCOPES_HEADER = "X-Auth-Scopes";

    private final Map<String, JwtValidator> validators;
    private final WafBlocking blocking;

    public JwtFilter(Map<String, JwtValidator> validators, WafBlocking blocking) {
        this.validators = Map.copyOf(validators);
        this.blocking = blocking;
    }

    @Override
    public int getOrder() {
        return WafStage.AUTHENTICATION.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest().mutate()
                .headers(h -> {
                    h.remove(SUBJECT_HEADER);
                    h.remove(SCOPES_HEADER);
                })
                .build();
        ServerWebExchange clean = exchange.mutate().request(request).build();
        String routeId = SecurityEventFactory.routeId(exchange);
        JwtValidator validator = routeId == null ? null : validators.get(routeId);
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.BLOCK);
        String path = request.getPath().pathWithinApplication().value();
        if (validator == null || mode == WafMode.OFF || HttpMethod.OPTIONS.equals(request.getMethod())
                || validator.excluded(path) || GatewayAttributes.allowlisted(exchange)) {
            return chain.filter(clean);
        }
        String authorization = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)
                || authorization.length() > 8192) {
            return fail(clean, chain, mode, "missing bearer token");
        }
        String token = authorization.substring(7).strip();
        return Mono.fromCallable(() -> validator.verify(token))
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(verified -> chain.filter(clean.mutate().request(clean.getRequest().mutate().headers(h -> {
                    h.set(SUBJECT_HEADER, verified.subject());
                    if (verified.scope() != null) {
                        h.set(SCOPES_HEADER, verified.scope());
                    }
                }).build()).build()))
                .onErrorResume(JwtValidator.InvalidToken.class, e -> fail(clean, chain, mode, e.getMessage()));
    }

    private Mono<Void> fail(ServerWebExchange exchange, GatewayFilterChain chain, WafMode mode, String reason) {
        var match = EngineRules.JWT_INVALID.match("HEADERS:authorization", reason);
        if (mode == WafMode.DETECT) {
            blocking.events().publish(SecurityEventFactory.create(exchange, mode, SecurityEvent.Action.DETECTED, 0,
                    match.score(), match.score(), List.of(match)));
            return chain.filter(exchange);
        }
        exchange.getResponse().getHeaders().set(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"");
        return blocking.reject(exchange, HttpStatus.UNAUTHORIZED, match, true);
    }
}
