package com.waf.zerotrustgateway.gateway.positive;

import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.core.positive.OpenApiValidator;
import com.waf.zerotrustgateway.gateway.filter.GatewayAttributes;
import com.waf.zerotrustgateway.gateway.filter.SecurityEventFactory;
import java.util.List;
import java.util.Map;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Positive security: on routes with an OpenAPI document ({@code waf.openapi.<route-id>}), requests
 * that the document does not describe add a critical match to the inspection result, so the
 * decision stage blocks them (BLOCK) or logs them (DETECT) like any other attack.
 */
public final class OpenApiFilter implements GlobalFilter, Ordered {

    private final Map<String, OpenApiValidator> validators;

    public OpenApiFilter(Map<String, OpenApiValidator> validators) {
        this.validators = Map.copyOf(validators);
    }

    @Override
    public int getOrder() {
        return WafStage.POSITIVE_SECURITY.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String routeId = SecurityEventFactory.routeId(exchange);
        OpenApiValidator validator = routeId == null ? null : validators.get(routeId);
        InspectionResult inspection = exchange.getAttribute(WafAttributes.INSPECTION);
        HttpRequestData data = exchange.getAttribute(GatewayAttributes.REQUEST_DATA);
        if (validator == null || inspection == null || data == null || GatewayAttributes.allowlisted(exchange)) {
            return chain.filter(exchange);
        }
        List<String> violations = validator.validate(data);
        if (!violations.isEmpty()) {
            List<RuleMatch> matches = violations.stream()
                    .map(v -> EngineRules.OPENAPI_VIOLATION.match("REQUEST", v))
                    .limit(3)
                    .toList();
            exchange.getAttributes().put(WafAttributes.INSPECTION, inspection.with(matches));
        }
        return chain.filter(exchange);
    }
}
