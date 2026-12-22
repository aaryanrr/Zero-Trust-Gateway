package com.waf.zerotrustgateway.gateway.policy;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.InspectionOptions;
import com.waf.zerotrustgateway.core.engine.WafInspector;
import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Everything the pipeline stages need, frozen at one point in time: the gateway's own settings
 * merged with the admin panel's live config. A change is a new object swapped in through
 * {@link WafPolicyHolder}, so a request always sees one consistent version.
 */
public record WafPolicy(
        long configVersion,
        WafInspector inspector,
        RoutePolicy defaults,
        Map<String, RoutePolicy> routes,
        AccessList allowList,
        AccessList denyList,
        RateLimitPolicy rateLimit,
        AutoBanPolicy autoBan,
        GeoPolicy geo,
        ReputationPolicy reputation,
        BotPolicy bot,
        ResponsePolicy response) {

    public WafPolicy {
        routes = Map.copyOf(routes);
    }

    public RoutePolicy forRoute(@Nullable String routeId) {
        if (routeId == null) {
            return defaults;
        }
        return routes.getOrDefault(routeId, defaults);
    }

    public record RoutePolicy(WafMode mode, InspectionOptions options, long maxBodyBytes) {
    }

    public record RateLimitPolicy(boolean enabled, int ipv6Prefix, boolean failOpen, List<RateLimitRule> rules) {

        public RateLimitPolicy {
            rules = List.copyOf(rules);
        }
    }

    public record AutoBanPolicy(boolean enabled, int strikeThreshold, int strikeWindowSeconds, int banSeconds,
            int maxBanSeconds) {
    }

    /** Country codes are upper case. */
    public record GeoPolicy(Set<String> blockedCountries, Set<String> allowedCountries, Set<Long> blockedAsns) {

        public GeoPolicy {
            blockedCountries = Set.copyOf(blockedCountries);
            allowedCountries = Set.copyOf(allowedCountries);
            blockedAsns = Set.copyOf(blockedAsns);
        }

        public boolean active() {
            return !blockedCountries.isEmpty() || !allowedCountries.isEmpty() || !blockedAsns.isEmpty();
        }
    }

    public record ReputationPolicy(Set<String> disabledFeeds, int abuseIpDbMinScore) {

        public ReputationPolicy {
            disabledFeeds = Set.copyOf(disabledFeeds);
        }
    }

    public record BotPolicy(List<String> honeypotPaths, List<String> challengePathPrefixes, int challengeDifficulty,
            boolean blockEmptyUserAgent) {

        public BotPolicy {
            honeypotPaths = List.copyOf(honeypotPaths);
            challengePathPrefixes = List.copyOf(challengePathPrefixes);
        }
    }

    public enum DataLeakAction { OFF, LOG, MASK, BLOCK }

    public record ResponsePolicy(boolean securityHeaders, List<String> removeHeaders, DataLeakAction dataLeakAction,
            int inspectMaxBytes) {

        public ResponsePolicy {
            removeHeaders = List.copyOf(removeHeaders);
        }
    }
}
