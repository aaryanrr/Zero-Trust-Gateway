package com.waf.zerotrustgateway.gateway.config;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.ProtocolPolicy;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Gateway settings under the {@code waf.*} prefix.
 *
 * <p>These are the startup defaults. From phase 3 the admin panel pushes live changes through
 * Redis, and these values apply until the first push arrives (or whenever Redis is unreachable).
 *
 * @param mode default action for flagged requests
 * @param trustedProxies addresses or CIDR blocks whose {@code X-Forwarded-For} is believed. Keep
 *     this to your nginx host(s): any network listed here can choose the client IP the WAF sees.
 * @param paranoiaLevel 1 (fewest false positives) to 4 (strictest)
 * @param anomalyThreshold total rule score at which a request is treated as an attack
 * @param maxBodyBytes largest request body accepted; bigger ones get 413 (except in OFF mode)
 * @param protocol method, content-type, charset, host and size limits
 * @param routes per-route overrides, keyed by gateway route id
 * @param exclusions rules switched off for given paths or variables (false-positive tuning)
 * @param rules where rules come from and which are disabled
 * @param events where security events are sent
 */
@Validated
@ConfigurationProperties(prefix = "waf")
public record WafProperties(
        @NotNull WafMode mode,
        @Nullable List<String> trustedProxies,
        @Nullable @Min(1) @Max(4) Integer paranoiaLevel,
        @Nullable @Min(1) Integer anomalyThreshold,
        @Nullable @Min(0) Long maxBodyBytes,
        @Nullable @Valid Protocol protocol,
        @Nullable Map<String, @Valid RouteOverride> routes,
        @Nullable List<@Valid Exclusion> exclusions,
        @Nullable Rules rules,
        @Nullable Events events) {

    public static final long DEFAULT_MAX_BODY_BYTES = 1024 * 1024;

    public WafProperties {
        trustedProxies = trustedProxies == null ? List.of() : List.copyOf(trustedProxies);
        paranoiaLevel = paranoiaLevel == null ? 1 : paranoiaLevel;
        anomalyThreshold = anomalyThreshold == null ? 5 : anomalyThreshold;
        maxBodyBytes = maxBodyBytes == null ? DEFAULT_MAX_BODY_BYTES : maxBodyBytes;
        protocol = protocol == null ? new Protocol(null, null, null, null, null, null, null) : protocol;
        routes = routes == null ? Map.of() : Map.copyOf(routes);
        exclusions = exclusions == null ? List.of() : List.copyOf(exclusions);
        rules = rules == null ? new Rules(null, null) : rules;
        events = events == null ? new Events(null) : events;
    }

    /** Unset fields keep {@link ProtocolPolicy#DEFAULTS}. */
    public record Protocol(
            @Nullable Set<String> allowedMethods,
            @Nullable Set<String> allowedContentTypes,
            @Nullable Set<String> allowedCharsets,
            @Nullable Set<String> allowedHosts,
            @Nullable @Min(1) Integer maxUriLength,
            @Nullable @Min(1) Integer maxHeaders,
            @Nullable @Min(1) Integer maxRanges) {

        public ProtocolPolicy toPolicy() {
            ProtocolPolicy d = ProtocolPolicy.DEFAULTS;
            return new ProtocolPolicy(
                    allowedMethods == null ? d.allowedMethods() : allowedMethods,
                    allowedContentTypes == null ? d.allowedContentTypes() : allowedContentTypes,
                    allowedCharsets == null ? d.allowedCharsets() : allowedCharsets,
                    allowedHosts == null ? d.allowedHosts() : allowedHosts,
                    maxUriLength == null ? d.maxUriLength() : maxUriLength,
                    maxHeaders == null ? d.maxHeaders() : maxHeaders,
                    maxRanges == null ? d.maxRanges() : maxRanges);
        }
    }

    /** Unset fields inherit the global value. */
    public record RouteOverride(
            @Nullable WafMode mode,
            @Nullable @Min(1) @Max(4) Integer paranoiaLevel,
            @Nullable @Min(1) Integer anomalyThreshold) {
    }

    /**
     * @param ruleIds rules to switch off; must not be empty (switching everything off is what
     *     {@code mode: OFF} on a route is for)
     * @param pathPrefix only at or below this path; unset means everywhere
     * @param targets only for these variables, e.g. {@code ARGS:review}; unset means the whole request
     */
    public record Exclusion(@NotNull Set<Integer> ruleIds, @Nullable String pathPrefix, @Nullable List<String> targets) {

        public Exclusion {
            if (ruleIds != null && ruleIds.isEmpty()) {
                throw new IllegalArgumentException("waf.exclusions[].rule-ids must list at least one rule");
            }
            targets = targets == null ? List.of() : List.copyOf(targets);
        }
    }

    /**
     * @param extraLocations YAML files or directories of {@code *.yml} files with your own rules
     * @param disabledIds rule ids to drop entirely
     */
    public record Rules(@Nullable List<String> extraLocations, @Nullable Set<Integer> disabledIds) {

        public Rules {
            extraLocations = extraLocations == null ? List.of() : List.copyOf(extraLocations);
            disabledIds = disabledIds == null ? Set.of() : Set.copyOf(disabledIds);
        }
    }

    public record Events(@Nullable RedisStream redisStream) {

        public Events {
            redisStream = redisStream == null ? new RedisStream(null, null, null) : redisStream;
        }
    }

    /**
     * @param enabled send events to a Redis stream for the admin panel
     * @param key stream name
     * @param maxLength approximate cap on stream entries; older ones are trimmed
     */
    public record RedisStream(@Nullable Boolean enabled, @Nullable String key, @Nullable Long maxLength) {

        public RedisStream {
            enabled = enabled == null ? Boolean.TRUE : enabled;
            key = key == null || key.isBlank() ? "waf:events" : key;
            maxLength = maxLength == null ? 100_000L : maxLength;
        }
    }
}
