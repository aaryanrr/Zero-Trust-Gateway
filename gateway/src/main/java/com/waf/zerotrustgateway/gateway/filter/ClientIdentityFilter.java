package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.RequestIds;
import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import com.waf.zerotrustgateway.core.net.ResolvedClient;
import com.waf.zerotrustgateway.core.net.TrustedProxies;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Locale;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * First pipeline stage. Gives each request an id and works out the real client address, then
 * rewrites the forwarding headers sent upstream so the backend sees only values the WAF vouches
 * for.
 *
 * <p>Spring Cloud Gateway's own {@code X-Forwarded-*} and {@code Forwarded} filters are turned off
 * in {@code application.yml}: they append to whatever the client sent, which passes spoofed values
 * to the backend.
 */
@Component
public class ClientIdentityFilter implements GlobalFilter, Ordered {

    public static final String REQUEST_ID_HEADER = "X-Request-Id";
    public static final String REAL_IP_HEADER = "X-Real-IP";

    private static final Logger log = LoggerFactory.getLogger(ClientIdentityFilter.class);

    /** Client-controlled headers removed before the request goes upstream. */
    private static final List<String> FORWARDING_HEADERS = List.of(
            "Forwarded",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-Forwarded-Port",
            "X-Forwarded-Prefix",
            "X-Forwarded-Server",
            "X-Original-Forwarded-For",
            "X-Client-IP",
            "X-Cluster-Client-IP",
            "True-Client-IP",
            "CF-Connecting-IP",
            "Fastly-Client-IP",
            REAL_IP_HEADER);

    private final ClientIpResolver resolver;
    private final TrustedProxies trustedProxies;

    public ClientIdentityFilter(ClientIpResolver resolver, TrustedProxies trustedProxies) {
        this.resolver = resolver;
        this.trustedProxies = trustedProxies;
    }

    @Override
    public int getOrder() {
        return WafStage.CLIENT_IDENTITY.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        InetSocketAddress remote = request.getRemoteAddress();
        if (remote == null || remote.getAddress() == null) {
            // Zero trust: a request whose origin cannot be identified is not forwarded.
            log.warn("Rejecting request with no remote address: {} {}", request.getMethod(), request.getPath());
            exchange.getResponse().setStatusCode(HttpStatus.BAD_REQUEST);
            return exchange.getResponse().setComplete();
        }

        HttpHeaders inbound = request.getHeaders();
        List<String> forwardedFor = inbound.getOrEmpty("X-Forwarded-For");
        ResolvedClient client = resolver.resolve(remote.getAddress(), forwardedFor);
        boolean peerTrusted = trustedProxies.isTrusted(remote.getAddress());

        String requestId = chooseRequestId(inbound.getFirst(REQUEST_ID_HEADER), peerTrusted);
        String proto = forwardedProto(request, inbound, peerTrusted);
        String host = inbound.getFirst(HttpHeaders.HOST);

        exchange.getAttributes().put(WafAttributes.REQUEST_ID, requestId);
        exchange.getAttributes().put(WafAttributes.CLIENT, client);

        if (client.forwardedHeaderInvalid()) {
            log.warn("[{}] Invalid X-Forwarded-For from trusted peer {}: {}",
                    requestId, remote.getAddress().getHostAddress(), sanitizeForLog(forwardedFor));
        }
        log.debug("[{}] client={} peer={} viaProxy={}", requestId, client.addressText(),
                remote.getAddress().getHostAddress(), client.viaTrustedProxy());

        ServerHttpRequest upstream = request.mutate()
                .headers(headers -> {
                    FORWARDING_HEADERS.forEach(headers::remove);
                    headers.set(REQUEST_ID_HEADER, requestId);
                    headers.set(REAL_IP_HEADER, client.addressText());
                    headers.set("X-Forwarded-For", client.addressText());
                    headers.set("X-Forwarded-Proto", proto);
                    if (host != null) {
                        headers.set("X-Forwarded-Host", host);
                    }
                })
                .build();

        exchange.getResponse().beforeCommit(() -> {
            exchange.getResponse().getHeaders().set(REQUEST_ID_HEADER, requestId);
            return Mono.empty();
        });
        return chain.filter(exchange.mutate().request(upstream).build());
    }

    private static String chooseRequestId(@Nullable String inboundId, boolean peerTrusted) {
        // Reuse nginx's id so logs line up across hops, but never take one from an untrusted client.
        if (peerTrusted && RequestIds.isValid(inboundId)) {
            return inboundId;
        }
        return RequestIds.generate();
    }

    private static String forwardedProto(ServerHttpRequest request, HttpHeaders inbound, boolean peerTrusted) {
        if (peerTrusted) {
            String claimed = inbound.getFirst("X-Forwarded-Proto");
            if (claimed != null) {
                String normalized = claimed.strip().toLowerCase(Locale.ROOT);
                if (normalized.equals("http") || normalized.equals("https")) {
                    return normalized;
                }
            }
        }
        String scheme = request.getURI().getScheme();
        return scheme == null ? "http" : scheme;
    }

    /** Keeps attacker-controlled text from forging log lines. */
    private static String sanitizeForLog(List<String> values) {
        String joined = String.join(", ", values);
        String truncated = joined.length() > 256 ? joined.substring(0, 256) + "..." : joined;
        return truncated.replaceAll("[\\p{Cntrl}]", "?");
    }
}
