package com.waf.zerotrustgateway.gateway.policy;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.InspectionOptions;
import com.waf.zerotrustgateway.core.engine.WafInspector;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Everything the inspection stages need, frozen at one point in time. A new policy (new rules,
 * new settings) is a new object swapped in through {@link WafPolicyHolder}, so a request always
 * sees one consistent version.
 *
 * @param inspector the rules and protocol policy
 * @param maxBodyBytes largest body accepted
 * @param defaults mode and options for routes without an override
 * @param routes per-route mode and options
 */
public record WafPolicy(
        WafInspector inspector,
        long maxBodyBytes,
        RoutePolicy defaults,
        Map<String, RoutePolicy> routes) {

    public WafPolicy {
        routes = Map.copyOf(routes);
    }

    public RoutePolicy forRoute(@Nullable String routeId) {
        if (routeId == null) {
            return defaults;
        }
        return routes.getOrDefault(routeId, defaults);
    }

    public record RoutePolicy(WafMode mode, InspectionOptions options) {
    }
}
