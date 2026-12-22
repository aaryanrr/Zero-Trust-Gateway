package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.net.ResolvedClient;
import com.waf.zerotrustgateway.gateway.geo.GeoInfo;
import java.time.Instant;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.ServerWebExchange;

public final class SecurityEventFactory {

    private SecurityEventFactory() {
    }

    public static SecurityEvent create(ServerWebExchange exchange, WafMode mode, SecurityEvent.Action action,
            int status, InspectionResult result) {
        return create(exchange, mode, action, status, result.anomalyScore(), result.threshold(), result.matches());
    }

    public static SecurityEvent create(ServerWebExchange exchange, WafMode mode, SecurityEvent.Action action,
            int status, int score, int threshold, List<RuleMatch> matches) {
        ServerHttpRequest request = exchange.getRequest();
        ResolvedClient client = exchange.getAttribute(WafAttributes.CLIENT);
        GeoInfo geo = GatewayAttributes.geo(exchange);
        return new SecurityEvent(
                Instant.now().toString(),
                GatewayAttributes.requestId(exchange),
                client == null ? "unknown" : client.addressText(),
                geo == null ? null : geo.country(),
                geo == null ? null : geo.asn(),
                request.getMethod().name(),
                request.getURI().getRawPath(),
                request.getHeaders().getFirst(HttpHeaders.HOST),
                request.getHeaders().getFirst(HttpHeaders.USER_AGENT),
                routeId(exchange),
                mode,
                action,
                status,
                score,
                threshold,
                matches.stream().map(SecurityEvent.Match::of).toList());
    }

    public static @Nullable String routeId(ServerWebExchange exchange) {
        Route route = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        return route == null ? null : route.getId();
    }
}
