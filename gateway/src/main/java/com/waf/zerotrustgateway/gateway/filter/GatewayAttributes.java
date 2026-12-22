package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.gateway.geo.GeoInfo;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.springframework.web.server.ServerWebExchange;

/** Per-request state shared by the gateway's filters. */
public final class GatewayAttributes {

    private static final String PREFIX = "com.waf.zerotrustgateway.gateway.";
    /** The {@link WafPolicy} snapshot this request uses from start to end. */
    public static final String POLICY = PREFIX + "policy";
    public static final String ROUTE_POLICY = PREFIX + "routePolicy";
    /** {@code Boolean.TRUE} if the client is on the allow list. */
    public static final String ALLOWLISTED = PREFIX + "allowlisted";
    /** {@code List<RuleMatch>} found before payload inspection (reputation, bot checks). */
    public static final String PRE_MATCHES = PREFIX + "preMatches";
    public static final String GEO = PREFIX + "geo";
    /** Rate-limit/ban subject: the client IP, IPv6 cut to its prefix. */
    public static final String SUBJECT = PREFIX + "subject";
    /** The buffered request as inspected ({@code HttpRequestData}), for later positive-security checks. */
    public static final String REQUEST_DATA = PREFIX + "requestData";

    private GatewayAttributes() {
    }

    public static @Nullable WafPolicy policy(ServerWebExchange exchange) {
        return exchange.getAttribute(POLICY);
    }

    public static WafPolicy.@Nullable RoutePolicy routePolicy(ServerWebExchange exchange) {
        return exchange.getAttribute(ROUTE_POLICY);
    }

    public static boolean allowlisted(ServerWebExchange exchange) {
        return Boolean.TRUE.equals(exchange.getAttribute(ALLOWLISTED));
    }

    public static @Nullable GeoInfo geo(ServerWebExchange exchange) {
        return exchange.getAttribute(GEO);
    }

    public static void addPreMatch(ServerWebExchange exchange, RuleMatch match) {
        List<RuleMatch> list = exchange.getAttribute(PRE_MATCHES);
        if (list == null) {
            list = new ArrayList<>();
            exchange.getAttributes().put(PRE_MATCHES, list);
        }
        list.add(match);
    }

    public static List<RuleMatch> preMatches(ServerWebExchange exchange) {
        List<RuleMatch> list = exchange.getAttribute(PRE_MATCHES);
        return list == null ? List.of() : list;
    }

    public static String requestId(ServerWebExchange exchange) {
        return exchange.getAttributeOrDefault(WafAttributes.REQUEST_ID, "");
    }
}
