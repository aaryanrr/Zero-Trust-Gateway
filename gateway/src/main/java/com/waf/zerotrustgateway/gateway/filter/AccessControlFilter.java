package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.net.ClientKeys;
import com.waf.zerotrustgateway.core.net.ResolvedClient;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.gateway.geo.GeoInfo;
import com.waf.zerotrustgateway.gateway.geo.GeoService;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyHolder;
import java.net.InetAddress;
import java.time.Instant;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Takes the policy snapshot for the request, then applies the allow and deny lists and the geo
 * rules. These are explicit operator decisions, so they are enforced in DETECT mode too (only OFF
 * turns them off). Allow-listed clients skip reputation, geo, rate limits and bans, but their
 * requests are still inspected.
 */
public class AccessControlFilter implements GlobalFilter, Ordered {

    private final WafPolicyHolder policies;
    private final GeoService geo;
    private final WafBlocking blocking;

    public AccessControlFilter(WafPolicyHolder policies, GeoService geo, WafBlocking blocking) {
        this.policies = policies;
        this.geo = geo;
        this.blocking = blocking;
    }

    @Override
    public int getOrder() {
        return WafStage.ACCESS_LISTS.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        WafPolicy policy = policies.get();
        WafPolicy.RoutePolicy route = policy.forRoute(SecurityEventFactory.routeId(exchange));
        exchange.getAttributes().put(GatewayAttributes.POLICY, policy);
        exchange.getAttributes().put(GatewayAttributes.ROUTE_POLICY, route);
        exchange.getAttributes().put(WafAttributes.MODE, route.mode());

        ResolvedClient client = exchange.getAttribute(WafAttributes.CLIENT);
        if (route.mode() == WafMode.OFF || client == null) {
            return chain.filter(exchange);
        }
        InetAddress address = client.address();
        exchange.getAttributes().put(GatewayAttributes.SUBJECT,
                ClientKeys.subject(address, policy.rateLimit().ipv6Prefix()));
        GeoInfo info = geo.available() ? geo.lookup(address) : GeoInfo.UNKNOWN;
        exchange.getAttributes().put(GatewayAttributes.GEO, info);

        Instant now = Instant.now();
        if (policy.allowList().contains(address, now)) {
            exchange.getAttributes().put(GatewayAttributes.ALLOWLISTED, Boolean.TRUE);
            return chain.filter(exchange);
        }
        if (policy.denyList().contains(address, now)) {
            return blocking.reject(exchange, HttpStatus.FORBIDDEN,
                    EngineRules.IP_DENY_LIST.match("CLIENT_IP", client.addressText()), false);
        }
        WafPolicy.GeoPolicy rules = policy.geo();
        if (rules.active()) {
            String country = info.country();
            if (country != null && (rules.blockedCountries().contains(country)
                    || (!rules.allowedCountries().isEmpty() && !rules.allowedCountries().contains(country)))) {
                return blocking.reject(exchange, HttpStatus.FORBIDDEN,
                        EngineRules.GEO_COUNTRY_BLOCKED.match("CLIENT_COUNTRY", country), false);
            }
            if (info.asn() != null && rules.blockedAsns().contains(info.asn())) {
                return blocking.reject(exchange, HttpStatus.FORBIDDEN,
                        EngineRules.GEO_ASN_BLOCKED.match("CLIENT_ASN", "AS" + info.asn()), false);
            }
        }
        return chain.filter(exchange);
    }
}
