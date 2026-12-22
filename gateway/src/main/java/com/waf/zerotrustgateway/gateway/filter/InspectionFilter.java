package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.core.http.Header;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyHolder;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Buffers the request body (up to the size limit), runs the protocol checks and the rule engine,
 * and leaves the {@link InspectionResult} for {@link DecisionFilter}. The body is then replayed
 * to the backend unchanged.
 *
 * <p>Oversized bodies are refused with 413 in DETECT mode as well: the WAF cannot inspect what it
 * will not buffer, and forwarding it uninspected would be a trivial bypass.
 */
public class InspectionFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(InspectionFilter.class);

    private final WafPolicyHolder policies;
    private final WafBlocking blocking;

    public InspectionFilter(WafPolicyHolder policies, WafBlocking blocking) {
        this.policies = policies;
        this.blocking = blocking;
    }

    @Override
    public int getOrder() {
        return WafStage.PROTOCOL.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        WafPolicy policy = GatewayAttributes.policy(exchange);
        String routeId = SecurityEventFactory.routeId(exchange);
        if (policy == null) {
            policy = policies.get();
            exchange.getAttributes().put(GatewayAttributes.POLICY, policy);
        }
        WafPolicy.RoutePolicy routePolicy = GatewayAttributes.routePolicy(exchange);
        if (routePolicy == null) {
            routePolicy = policy.forRoute(routeId);
            exchange.getAttributes().put(GatewayAttributes.ROUTE_POLICY, routePolicy);
            exchange.getAttributes().put(WafAttributes.MODE, routePolicy.mode());
        }
        if (routePolicy.mode() == WafMode.OFF) {
            return chain.filter(exchange);
        }

        ServerHttpRequest request = exchange.getRequest();
        long declaredLength = request.getHeaders().getContentLength();
        long maxBody = routePolicy.maxBodyBytes();
        if (declaredLength > maxBody) {
            return tooLarge(exchange, routePolicy, "Content-Length " + declaredLength);
        }

        int limit = (int) Math.min(maxBody, Integer.MAX_VALUE - 8);
        WafPolicy snapshot = policy;
        WafPolicy.RoutePolicy route = routePolicy;
        return DataBufferUtils.join(request.getBody(), limit)
                .map(InspectionFilter::toBytes)
                .defaultIfEmpty(new byte[0])
                .onErrorMap(DataBufferLimitException.class, BodyTooLarge::new)
                .flatMap(body -> inspect(exchange, chain, snapshot, route, routeId, body))
                .onErrorResume(BodyTooLarge.class, e -> tooLarge(exchange, route, "body over " + maxBody + " bytes"));
    }

    private Mono<Void> inspect(ServerWebExchange exchange, GatewayFilterChain chain, WafPolicy policy,
            WafPolicy.RoutePolicy routePolicy, @Nullable String routeId, byte[] body) {
        HttpRequestData data = toRequestData(exchange.getRequest(), body, routeId);
        exchange.getAttributes().put(GatewayAttributes.REQUEST_DATA, data);
        return Mono.fromCallable(() -> policy.inspector().inspect(data, routePolicy.options()))
                .subscribeOn(Schedulers.parallel())
                .onErrorResume(e -> {
                    // Fail closed: an engine bug must not become a way past the WAF.
                    log.error("[{}] Inspection failed", exchange.getAttributeOrDefault(WafAttributes.REQUEST_ID, ""), e);
                    return Mono.just(InspectionResult.clean(routePolicy.options().anomalyThreshold())
                            .with(List.of(EngineRules.INSPECTION_FAILED.match("REQUEST", e.getClass().getSimpleName()))));
                })
                .flatMap(inspected -> {
                    List<RuleMatch> pre = GatewayAttributes.preMatches(exchange);
                    InspectionResult result = pre.isEmpty() ? inspected : inspected.with(pre);
                    exchange.getAttributes().put(WafAttributes.INSPECTION, result);
                    ServerHttpRequest replay = replay(exchange, body);
                    return chain.filter(exchange.mutate().request(replay).build());
                });
    }

    private Mono<Void> tooLarge(ServerWebExchange exchange, WafPolicy.RoutePolicy routePolicy, String detail) {
        return blocking.reject(exchange, HttpStatus.CONTENT_TOO_LARGE,
                EngineRules.BODY_TOO_LARGE.match("REQUEST_BODY", detail), false);
    }

    /** Marks a body-limit error so it cannot be confused with one from further down the chain. */
    private static final class BodyTooLarge extends RuntimeException {
        BodyTooLarge(Throwable cause) {
            super(cause);
        }
    }

    private static ServerHttpRequest replay(ServerWebExchange exchange, byte[] body) {
        return new ServerHttpRequestDecorator(exchange.getRequest()) {
            @Override
            public Flux<DataBuffer> getBody() {
                if (body.length == 0) {
                    return Flux.empty();
                }
                return Flux.defer(() -> Flux.just(exchange.getResponse().bufferFactory().wrap(body)));
            }
        };
    }

    private static byte[] toBytes(DataBuffer buffer) {
        try {
            byte[] bytes = new byte[buffer.readableByteCount()];
            buffer.read(bytes);
            return bytes;
        } finally {
            DataBufferUtils.release(buffer);
        }
    }

    static HttpRequestData toRequestData(ServerHttpRequest request, byte[] body, @Nullable String routeId) {
        List<Header> headers = new ArrayList<>();
        request.getHeaders().forEach((name, values) -> values.forEach(v -> headers.add(new Header(name, v))));
        String rawPath = request.getURI().getRawPath();
        return new HttpRequestData(
                request.getMethod().name(),
                rawPath == null || rawPath.isEmpty() ? "/" : rawPath,
                request.getURI().getRawQuery(),
                headers,
                body,
                routeId);
    }
}
