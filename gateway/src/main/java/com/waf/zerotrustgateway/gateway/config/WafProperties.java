package com.waf.zerotrustgateway.gateway.config;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.ProtocolPolicy;
import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import java.time.Duration;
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
 * @param ipLists static allow and deny lists (the admin panel adds its own)
 * @param rateLimit Redis rate limiting
 * @param autoBan banning repeat offenders
 * @param geo country and ASN lookup and blocking
 * @param reputation IP blocklist feeds and AbuseIPDB
 * @param liveConfig whether to apply settings pushed by the admin panel
 * @param bot honeypots, proof-of-work challenge and User-Agent checks
 * @param jwt JWT validation for routes
 * @param openapi OpenAPI validation for routes
 * @param response response headers and data-leak protection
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
        @Nullable Events events,
        @Nullable IpLists ipLists,
        @Nullable RateLimit rateLimit,
        @Nullable AutoBan autoBan,
        @Nullable Geo geo,
        @Nullable Reputation reputation,
        @Nullable LiveConfigSettings liveConfig,
        @Nullable Bot bot,
        @Nullable Map<String, Jwt> jwt,
        @Nullable Map<String, OpenApi> openapi,
        @Nullable ResponseProtection response) {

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
        ipLists = ipLists == null ? new IpLists(null, null) : ipLists;
        rateLimit = rateLimit == null ? new RateLimit(null, null, null, null) : rateLimit;
        autoBan = autoBan == null ? new AutoBan(null, null, null, null, null) : autoBan;
        geo = geo == null ? new Geo(null, null, null, null, null) : geo;
        reputation = reputation == null ? new Reputation(null, null, null) : reputation;
        liveConfig = liveConfig == null ? new LiveConfigSettings(null, null) : liveConfig;
        bot = bot == null ? new Bot(null, null, null, null, null) : bot;
        jwt = jwt == null ? Map.of() : Map.copyOf(jwt);
        openapi = openapi == null ? Map.of() : Map.copyOf(openapi);
        response = response == null ? new ResponseProtection(null, null, null, null) : response;
    }

    /** Addresses or CIDR blocks. Allow-listed clients skip reputation, geo, rate limits and bans. */
    public record IpLists(@Nullable List<String> allow, @Nullable List<String> deny) {

        public IpLists {
            allow = allow == null ? List.of() : List.copyOf(allow);
            deny = deny == null ? List.of() : List.copyOf(deny);
        }
    }

    /**
     * @param enabled count requests in Redis
     * @param ipv6Prefix IPv6 clients are counted per prefix of this length
     * @param failOpen if Redis is unreachable, let requests through (true) or answer 503 (false)
     * @param rules the limits; the first one exceeded wins
     */
    public record RateLimit(@Nullable Boolean enabled, @Nullable @Min(32) @Max(128) Integer ipv6Prefix,
            @Nullable Boolean failOpen, @Nullable List<RateLimitRule> rules) {

        public RateLimit {
            enabled = enabled == null ? Boolean.TRUE : enabled;
            ipv6Prefix = ipv6Prefix == null ? 64 : ipv6Prefix;
            failOpen = failOpen == null ? Boolean.TRUE : failOpen;
            rules = rules == null ? List.of() : List.copyOf(rules);
        }
    }

    /** See {@link com.waf.zerotrustgateway.core.config.LiveConfig.AutoBan}. */
    public record AutoBan(@Nullable Boolean enabled, @Nullable Integer strikeThreshold,
            @Nullable Integer strikeWindowSeconds, @Nullable Integer banSeconds, @Nullable Integer maxBanSeconds) {

        public AutoBan {
            enabled = enabled == null ? Boolean.TRUE : enabled;
            strikeThreshold = strikeThreshold == null ? 10 : strikeThreshold;
            strikeWindowSeconds = strikeWindowSeconds == null ? 300 : strikeWindowSeconds;
            banSeconds = banSeconds == null ? 900 : banSeconds;
            maxBanSeconds = maxBanSeconds == null ? 7 * 86_400 : maxBanSeconds;
        }
    }

    /**
     * @param countryDb path to a MaxMind GeoLite2-Country or DB-IP country-lite {@code .mmdb} file
     * @param asnDb path to a GeoLite2-ASN or DB-IP asn-lite {@code .mmdb} file
     */
    public record Geo(@Nullable String countryDb, @Nullable String asnDb, @Nullable Set<String> blockedCountries,
            @Nullable Set<String> allowedCountries, @Nullable Set<Long> blockedAsns) {

        public Geo {
            blockedCountries = blockedCountries == null ? Set.of() : Set.copyOf(blockedCountries);
            allowedCountries = allowedCountries == null ? Set.of() : Set.copyOf(allowedCountries);
            blockedAsns = blockedAsns == null ? Set.of() : Set.copyOf(blockedAsns);
        }
    }

    /**
     * @param cacheDir where downloaded feeds are kept, so a restart works offline
     * @param feeds blocklists to download
     * @param abuseipdb AbuseIPDB settings
     */
    public record Reputation(@Nullable String cacheDir, @Nullable List<Feed> feeds, @Nullable AbuseIpDb abuseipdb) {

        public Reputation {
            cacheDir = cacheDir == null || cacheDir.isBlank() ? "./data/feeds" : cacheDir;
            feeds = feeds == null ? List.of() : List.copyOf(feeds);
            abuseipdb = abuseipdb == null ? new AbuseIpDb(null, null, null, null, null, null, null, null) : abuseipdb;
        }
    }

    /**
     * @param name short id, e.g. {@code firehol-level1}
     * @param url plain-text or JSON-lines list (see FeedParser)
     * @param refresh how often to download
     * @param headers extra request headers
     */
    public record Feed(@NotNull String name, @NotNull String url, @Nullable Duration refresh, @Nullable Boolean enabled,
            @Nullable Map<String, String> headers) {

        public Feed {
            refresh = refresh == null ? Duration.ofHours(6) : refresh;
            enabled = enabled == null ? Boolean.TRUE : enabled;
            headers = headers == null ? Map.of() : Map.copyOf(headers);
            if (name != null && !name.matches("[a-z0-9-]{1,40}")) {
                throw new IllegalArgumentException("Feed name must be 1-40 of [a-z0-9-]: " + name);
            }
        }
    }

    /**
     * AbuseIPDB (free plan: 5 blacklist downloads and 1,000 checks a day).
     *
     * @param apiKey your key; without it AbuseIPDB is off
     * @param blacklistConfidence lowest confidence included in the daily blacklist download
     * @param blacklistRefresh how often to download it (6h = 4 of the 5 daily calls)
     * @param checkEnabled also look up clients not on the blacklist (in the background; the first
     *     request is not delayed)
     * @param checkDailyBudget most lookups per day, shared by all gateways
     * @param minScore confidence at which a looked-up client is flagged
     * @param cacheTtl how long a lookup result is kept
     */
    public record AbuseIpDb(@Nullable String apiKey, @Nullable String baseUrl, @Nullable Integer blacklistConfidence,
            @Nullable Duration blacklistRefresh, @Nullable Boolean checkEnabled, @Nullable Integer checkDailyBudget,
            @Nullable Integer minScore, @Nullable Duration cacheTtl) {

        public AbuseIpDb {
            apiKey = apiKey == null || apiKey.isBlank() ? null : apiKey.strip();
            baseUrl = baseUrl == null || baseUrl.isBlank() ? "https://api.abuseipdb.com/api/v2" : baseUrl;
            blacklistConfidence = blacklistConfidence == null ? 90 : blacklistConfidence;
            blacklistRefresh = blacklistRefresh == null ? Duration.ofHours(6) : blacklistRefresh;
            checkEnabled = checkEnabled == null ? Boolean.TRUE : checkEnabled;
            checkDailyBudget = checkDailyBudget == null ? 900 : checkDailyBudget;
            minScore = minScore == null ? 75 : minScore;
            cacheTtl = cacheTtl == null ? Duration.ofHours(24) : cacheTtl;
        }

        public boolean enabled() {
            return apiKey != null;
        }
    }

    /** @param pollInterval re-read the config this often, in case a change notification was missed */
    public record LiveConfigSettings(@Nullable Boolean enabled, @Nullable Duration pollInterval) {

        public LiveConfigSettings {
            enabled = enabled == null ? Boolean.TRUE : enabled;
            pollInterval = pollInterval == null ? Duration.ofSeconds(30) : pollInterval;
        }
    }

    /**
     * @param challengeSecret HMAC key for challenge cookies; random per start if unset (then
     *     several gateways need the same value)
     */
    public record Bot(@Nullable List<String> honeypotPaths, @Nullable List<String> challengePathPrefixes,
            @Nullable Integer challengeDifficulty, @Nullable Boolean blockEmptyUserAgent,
            @Nullable String challengeSecret) {

        public Bot {
            honeypotPaths = honeypotPaths == null ? List.of() : List.copyOf(honeypotPaths);
            challengePathPrefixes = challengePathPrefixes == null ? List.of() : List.copyOf(challengePathPrefixes);
            challengeDifficulty = challengeDifficulty == null ? 16 : challengeDifficulty;
            blockEmptyUserAgent = blockEmptyUserAgent == null ? Boolean.FALSE : blockEmptyUserAgent;
        }
    }

    /**
     * JWT validation for one route.
     *
     * @param jwksUri key set URL (RS256/ES256), or
     * @param secret shared HMAC secret (HS256), at least 32 bytes
     * @param issuer required {@code iss}
     * @param audience required {@code aud}
     * @param excludePaths path prefixes on the route that need no token (e.g. the login endpoint)
     */
    public record Jwt(@Nullable String jwksUri, @Nullable String secret, @Nullable String issuer,
            @Nullable String audience, @Nullable List<String> excludePaths, @Nullable Duration clockSkew) {

        public Jwt {
            excludePaths = excludePaths == null ? List.of() : List.copyOf(excludePaths);
            clockSkew = clockSkew == null ? Duration.ofSeconds(60) : clockSkew;
        }
    }

    /**
     * OpenAPI validation for one route.
     *
     * @param spec path to an OpenAPI 3 YAML or JSON file
     * @param basePath prefix the spec's paths sit under (e.g. {@code /api/v1})
     */
    public record OpenApi(@NotNull String spec, @Nullable String basePath) {
    }

    /**
     * @param inspectMaxBytes response bodies up to this size are checked for leaks
     */
    public record ResponseProtection(@Nullable Boolean securityHeaders, @Nullable List<String> removeHeaders,
            @Nullable String dataLeakAction, @Nullable Integer inspectMaxBytes) {

        public ResponseProtection {
            securityHeaders = securityHeaders == null ? Boolean.TRUE : securityHeaders;
            removeHeaders = removeHeaders == null ? List.of("Server", "X-Powered-By", "X-AspNet-Version") : removeHeaders;
            dataLeakAction = dataLeakAction == null ? "LOG" : dataLeakAction;
            inspectMaxBytes = inspectMaxBytes == null ? 256 * 1024 : inspectMaxBytes;
        }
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
