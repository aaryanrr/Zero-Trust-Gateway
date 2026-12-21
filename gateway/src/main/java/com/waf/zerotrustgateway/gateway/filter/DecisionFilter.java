package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.gateway.event.SecurityEvents;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Acts on the inspection result: in BLOCK mode an attack gets 403, in DETECT mode it is forwarded
 * and reported. Every request with a rule match produces a security event.
 */
@Component
public class DecisionFilter implements GlobalFilter, Ordered {

    private final SecurityEvents events;

    public DecisionFilter(SecurityEvents events) {
        this.events = events;
    }

    @Override
    public int getOrder() {
        return WafStage.DECISION.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        InspectionResult result = exchange.getAttribute(WafAttributes.INSPECTION);
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.OFF);
        if (result == null || !result.hasMatches() || mode == WafMode.OFF) {
            return chain.filter(exchange);
        }
        if (result.isAttack() && mode == WafMode.BLOCK) {
            events.publish(SecurityEventFactory.create(exchange, mode, SecurityEvent.Action.BLOCKED,
                    HttpStatus.FORBIDDEN.value(), result));
            return WafResponses.reject(exchange, HttpStatus.FORBIDDEN);
        }
        SecurityEvent.Action action = result.isAttack() ? SecurityEvent.Action.DETECTED : SecurityEvent.Action.LOGGED;
        events.publish(SecurityEventFactory.create(exchange, mode, action, 0, result));
        return chain.filter(exchange);
    }
}
