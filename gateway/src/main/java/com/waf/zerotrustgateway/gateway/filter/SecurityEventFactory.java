package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.net.ResolvedClient;
import java.time.Instant;
import org.jspecify.annotations.Nullable;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.ServerWebExchange;

final class SecurityEventFactory {

    private SecurityEventFactory() {
    }

    static SecurityEvent create(ServerWebExchange exchange, WafMode mode, SecurityEvent.Action action, int status,
            InspectionResult result) {
        ServerHttpRequest request = exchange.getRequest();
        ResolvedClient client = exchange.getAttribute(WafAttributes.CLIENT);
        return new SecurityEvent(
                Instant.now().toString(),
                exchange.getAttributeOrDefault(WafAttributes.REQUEST_ID, ""),
                client == null ? "unknown" : client.addressText(),
                request.getMethod().name(),
                request.getURI().getRawPath(),
                request.getHeaders().getFirst(HttpHeaders.HOST),
                request.getHeaders().getFirst(HttpHeaders.USER_AGENT),
                routeId(exchange),
                mode,
                action,
                status,
                result.anomalyScore(),
                result.threshold(),
                result.matches().stream().map(SecurityEvent.Match::of).toList());
    }

    static @Nullable String routeId(ServerWebExchange exchange) {
        Route route = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        return route == null ? null : route.getId();
    }
}
