package com.waf.zerotrustgateway.core.config;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Settings the admin panel changes at runtime. The admin stores them in PostgreSQL and publishes
 * them to Redis ({@link LiveConfigCodec#KEY}); every gateway applies them within a second.
 *
 * <p>Every field is optional: {@code null} means "keep the gateway's own setting from
 * application.yml / environment". Lists replace (not extend) the gateway's lists when set,
 * except the IP allow and deny lists, which are added to the static ones.
 */
public record LiveConfig(
        long version,
        @Nullable String updatedAt,
        @Nullable String updatedBy,
        @Nullable WafMode mode,
        @Nullable Integer paranoiaLevel,
        @Nullable Integer anomalyThreshold,
        @Nullable Long maxBodyBytes,
        @Nullable Map<String, RouteSettings> routes,
        @Nullable List<Exclusion> exclusions,
        @Nullable Set<Integer> disabledRuleIds,
        @Nullable String customRules,
        @Nullable List<RateLimitRule> rateLimits,
        @Nullable AutoBan autoBan,
        @Nullable List<IpEntry> allowList,
        @Nullable List<IpEntry> denyList,
        @Nullable Geo geo,
        @Nullable Reputation reputation,
        @Nullable Bot bot,
        @Nullable ResponseProtection response) {

    public static LiveConfig empty() {
        return new LiveConfig(0, null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null);
    }

    /** Per-route overrides. Unset fields inherit. */
    public record RouteSettings(
            @Nullable WafMode mode,
            @Nullable Integer paranoiaLevel,
            @Nullable Integer anomalyThreshold,
            @Nullable Long maxBodyBytes) {
    }

    public record Exclusion(Set<Integer> ruleIds, @Nullable String pathPrefix, @Nullable List<String> targets,
            @Nullable String note) {
    }

    /** One allow or deny list entry. {@code expiresAt} (ISO-8601) makes it temporary. */
    public record IpEntry(String cidr, @Nullable String note, @Nullable String expiresAt, @Nullable String addedBy) {
    }

    /**
     * Repeat offenders are banned: {@code strikeThreshold} blocked requests within
     * {@code strikeWindowSeconds} ban the client for {@code banSeconds}, doubling for each further
     * ban within a week, up to {@code maxBanSeconds}.
     */
    public record AutoBan(
            @Nullable Boolean enabled,
            @Nullable Integer strikeThreshold,
            @Nullable Integer strikeWindowSeconds,
            @Nullable Integer banSeconds,
            @Nullable Integer maxBanSeconds) {
    }

    /**
     * @param blockedCountries ISO 3166 alpha-2 codes to block
     * @param allowedCountries if set, every other country is blocked
     * @param blockedAsns autonomous system numbers to block (hosting providers, for example)
     */
    public record Geo(@Nullable Set<String> blockedCountries, @Nullable Set<String> allowedCountries,
            @Nullable Set<Long> blockedAsns) {
    }

    /**
     * @param disabledFeeds feed names to ignore
     * @param abuseIpDbMinScore AbuseIPDB confidence (0-100) at which a client is flagged
     */
    public record Reputation(@Nullable Set<String> disabledFeeds, @Nullable Integer abuseIpDbMinScore) {
    }

    /**
     * @param honeypotPaths paths no real user requests ({@code /.env}, {@code /wp-login.php}); a hit
     *     bans the client at once
     * @param challengePathPrefixes browser routes that need a solved proof-of-work challenge
     * @param challengeDifficulty leading zero bits required (16 = about 65,000 hashes)
     * @param blockEmptyUserAgent reject requests without a User-Agent
     */
    public record Bot(
            @Nullable List<String> honeypotPaths,
            @Nullable List<String> challengePathPrefixes,
            @Nullable Integer challengeDifficulty,
            @Nullable Boolean blockEmptyUserAgent) {
    }

    /**
     * @param securityHeaders add standard security headers to responses
     * @param removeHeaders response headers to strip ({@code Server}, {@code X-Powered-By})
     * @param dataLeakAction what to do when a response leaks card numbers or stack traces:
     *     OFF, LOG, MASK (replace them) or BLOCK (send a generic 502)
     */
    public record ResponseProtection(
            @Nullable Boolean securityHeaders,
            @Nullable List<String> removeHeaders,
            @Nullable String dataLeakAction) {
    }
}
