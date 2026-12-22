package com.waf.zerotrustgateway.gateway.config;

import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import com.waf.zerotrustgateway.core.net.TrustedProxies;
import com.waf.zerotrustgateway.gateway.ban.BanService;
import com.waf.zerotrustgateway.gateway.event.LoggingSecurityEventPublisher;
import com.waf.zerotrustgateway.gateway.event.RedisStreamSecurityEventPublisher;
import com.waf.zerotrustgateway.gateway.event.SecurityEventPublisher;
import com.waf.zerotrustgateway.gateway.event.SecurityEvents;
import com.waf.zerotrustgateway.gateway.filter.AccessControlFilter;
import com.waf.zerotrustgateway.gateway.filter.DecisionFilter;
import com.waf.zerotrustgateway.gateway.filter.InspectionFilter;
import com.waf.zerotrustgateway.gateway.filter.RateLimitFilter;
import com.waf.zerotrustgateway.gateway.filter.ReputationFilter;
import com.waf.zerotrustgateway.gateway.filter.WafBlocking;
import com.waf.zerotrustgateway.gateway.geo.GeoService;
import com.waf.zerotrustgateway.gateway.live.LiveConfigService;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyFactory;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyHolder;
import com.waf.zerotrustgateway.gateway.ratelimit.RateLimiter;
import com.waf.zerotrustgateway.gateway.ratelimit.RedisHealth;
import io.lettuce.core.ClientOptions;
import io.lettuce.core.TimeoutOptions;
import org.springframework.boot.data.redis.autoconfigure.LettuceClientConfigurationBuilderCustomizer;
import com.waf.zerotrustgateway.gateway.reputation.AbuseIpDbChecker;
import com.waf.zerotrustgateway.gateway.reputation.FeedService;
import io.micrometer.core.instrument.MeterRegistry;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.waf.zerotrustgateway.core.positive.OpenApiValidator;
import com.waf.zerotrustgateway.gateway.auth.JwtFilter;
import com.waf.zerotrustgateway.gateway.auth.JwtValidator;
import com.waf.zerotrustgateway.gateway.bot.BotFilter;
import com.waf.zerotrustgateway.gateway.bot.ChallengeEndpoint;
import com.waf.zerotrustgateway.gateway.bot.ChallengeService;
import com.waf.zerotrustgateway.gateway.positive.OpenApiFilter;
import com.waf.zerotrustgateway.gateway.response.ResponseProtectionFilter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.core.io.ResourceLoader;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;

@Configuration(proxyBeanMethods = false)
class WafConfiguration {

    private static final Logger log = LoggerFactory.getLogger(WafConfiguration.class);

    @Bean
    TrustedProxies trustedProxies(WafProperties properties) {
        // Invalid entries throw here, so a typo stops startup instead of silently trusting nothing.
        TrustedProxies proxies = TrustedProxies.of(properties.trustedProxies());
        log.info("WAF mode={} trustedProxies={}", properties.mode(), proxies.blocks());
        return proxies;
    }

    @Bean
    ClientIpResolver clientIpResolver(TrustedProxies trustedProxies) {
        return new ClientIpResolver(trustedProxies);
    }

    @Bean
    WafPolicyHolder wafPolicyHolder(WafProperties properties) {
        // Bad rules, exclusions or limits throw here and stop startup.
        WafPolicy policy = WafPolicyFactory.build(properties);
        log.info("WAF rules={} paranoia={} threshold={} maxBodyBytes={} routeOverrides={} rateLimits={}",
                policy.inspector().ruleEngine().ruleSet().rules().size(), properties.paranoiaLevel(),
                properties.anomalyThreshold(), properties.maxBodyBytes(), properties.routes().keySet(),
                policy.rateLimit().rules().size());
        return new WafPolicyHolder(policy);
    }

    @Bean
    SecurityEvents securityEvents(WafProperties properties, ReactiveStringRedisTemplate redis, MeterRegistry meters) {
        List<SecurityEventPublisher> publishers = new ArrayList<>();
        publishers.add(new LoggingSecurityEventPublisher());
        WafProperties.RedisStream stream = properties.events().redisStream();
        if (stream.enabled()) {
            publishers.add(new RedisStreamSecurityEventPublisher(redis, stream.key(), stream.maxLength()));
        }
        return new SecurityEvents(publishers, meters);
    }

    @Bean(destroyMethod = "close")
    GeoService geoService(WafProperties properties) {
        return new GeoService(properties.geo().countryDb(), properties.geo().asnDb());
    }

    @Bean(destroyMethod = "close")
    FeedService feedService(WafProperties properties, ReactiveStringRedisTemplate redis) {
        List<FeedService.Feed> configured = properties.reputation().feeds().stream()
                .filter(WafProperties.Feed::enabled)
                .map(f -> new FeedService.Feed(f.name(), f.url(), f.refresh(), f.headers()))
                .toList();
        WafProperties.AbuseIpDb abuse = properties.reputation().abuseipdb();
        FeedService.Feed abuseFeed = null;
        if (abuse.enabled()) {
            // Free plan: 5 blacklist calls a day, so never more often than every 5 hours.
            Duration refresh = abuse.blacklistRefresh().compareTo(Duration.ofHours(5)) < 0
                    ? Duration.ofHours(5) : abuse.blacklistRefresh();
            abuseFeed = new FeedService.Feed("abuseipdb",
                    abuse.baseUrl() + "/blacklist?confidenceMinimum=" + abuse.blacklistConfidence() + "&limit=10000",
                    refresh, Map.of("Key", abuse.apiKey(), "Accept", "text/plain"));
        }
        FeedService service = new FeedService(FeedService.definitions(configured, abuseFeed),
                Path.of(properties.reputation().cacheDir()), redis);
        service.start();
        log.info("Reputation feeds: {}", service.names());
        return service;
    }

    @Bean
    @Nullable AbuseIpDbChecker abuseIpDbChecker(WafProperties properties, ReactiveStringRedisTemplate redis) {
        WafProperties.AbuseIpDb abuse = properties.reputation().abuseipdb();
        if (!abuse.enabled() || !abuse.checkEnabled()) {
            return null;
        }
        return new AbuseIpDbChecker(redis, abuse.baseUrl(), abuse.apiKey(), abuse.checkDailyBudget(), abuse.cacheTtl());
    }

    @Bean
    BanService banService(ReactiveStringRedisTemplate redis) {
        return new BanService(redis);
    }

    @Bean
    WafBlocking wafBlocking(SecurityEvents events, BanService bans) {
        return new WafBlocking(events, bans);
    }

    @Bean
    AccessControlFilter accessControlFilter(WafPolicyHolder holder, GeoService geo, WafBlocking blocking) {
        return new AccessControlFilter(holder, geo, blocking);
    }

    @Bean
    RedisHealth redisHealth() {
        return new RedisHealth();
    }

    /** Fail fast while Redis is disconnected instead of queueing commands until a timeout. */
    @Bean
    LettuceClientConfigurationBuilderCustomizer lettuceFailFast() {
        return builder -> builder.clientOptions(ClientOptions.builder()
                .disconnectedBehavior(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS)
                .timeoutOptions(TimeoutOptions.enabled(Duration.ofSeconds(2)))
                .build());
    }

    @Bean
    ReputationFilter reputationFilter(FeedService feeds, ObjectProvider<AbuseIpDbChecker> checker, RedisHealth health) {
        return new ReputationFilter(feeds, checker.getIfAvailable(), health);
    }

    @Bean
    RateLimitFilter rateLimitFilter(ReactiveStringRedisTemplate redis, WafBlocking blocking, RedisHealth health) {
        return new RateLimitFilter(new RateLimiter(redis), blocking, health);
    }

    @Bean
    InspectionFilter inspectionFilter(WafPolicyHolder holder, WafBlocking blocking) {
        return new InspectionFilter(holder, blocking);
    }

    @Bean
    DecisionFilter decisionFilter(WafBlocking blocking) {
        return new DecisionFilter(blocking);
    }

    @Bean(destroyMethod = "close")
    LiveConfigService liveConfigService(WafProperties properties, WafPolicyHolder holder,
            ReactiveStringRedisTemplate redis, ReactiveRedisConnectionFactory connections, FeedService feeds,
            GeoService geo) {
        LiveConfigService service = new LiveConfigService(properties, holder, redis, connections, feeds, geo,
                properties.reputation().abuseipdb().enabled());
        service.start();
        return service;
    }

    // ----------------------------------------------------------------------------------------
    // Phase 5: bots, JWT, OpenAPI, response protection
    // ----------------------------------------------------------------------------------------

    @Bean
    ChallengeService challengeService(WafProperties properties, ReactiveStringRedisTemplate redis) {
        return new ChallengeService(challengeKey(properties, redis), Clock.systemUTC());
    }

    @Bean
    BotFilter botFilter(ChallengeService challenges, WafBlocking blocking) {
        return new BotFilter(challenges, blocking);
    }

    @Bean
    ChallengeEndpoint challengeEndpoint(ChallengeService challenges, ClientIpResolver resolver, WafProperties properties,
            SecurityEvents events) {
        return new ChallengeEndpoint(challenges, resolver, properties.rateLimit().ipv6Prefix(), events);
    }

    @Bean
    JwtFilter jwtFilter(WafProperties properties, WafBlocking blocking) {
        Map<String, JwtValidator> validators = new LinkedHashMap<>();
        if (properties.jwt() != null) {
            properties.jwt().forEach((route, config) -> {
                try {
                    validators.put(route, new JwtValidator(config));
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("waf.jwt." + route + ": " + e.getMessage(), e);
                }
            });
        }
        return new JwtFilter(validators, blocking);
    }

    @Bean
    OpenApiFilter openApiFilter(WafProperties properties, ResourceLoader resources) {
        Map<String, OpenApiValidator> validators = new LinkedHashMap<>();
        if (properties.openapi() != null) {
            properties.openapi().forEach((route, config) -> {
                String location = config.spec().contains(":") ? config.spec() : "file:" + config.spec();
                try (var in = resources.getResource(location).getInputStream()) {
                    validators.put(route, OpenApiValidator.load(new String(in.readAllBytes(), StandardCharsets.UTF_8),
                            config.basePath()));
                    log.info("Route {}: requests are checked against the OpenAPI document {}", route, config.spec());
                } catch (IOException | IllegalArgumentException e) {
                    throw new IllegalArgumentException("waf.openapi." + route + ": cannot load " + config.spec() + ": "
                            + e.getMessage(), e);
                }
            });
        }
        return new OpenApiFilter(validators);
    }

    @Bean
    ResponseProtectionFilter responseProtectionFilter(SecurityEvents events) {
        return new ResponseProtectionFilter(events);
    }

    /**
     * The configured challenge secret, or one shared by all gateways through Redis (so a pass from
     * one gateway works on the others), or a local one if Redis is down at startup.
     */
    private static byte[] challengeKey(WafProperties properties, ReactiveStringRedisTemplate redis) {
        String configured = properties.bot().challengeSecret();
        if (configured != null && !configured.isBlank()) {
            return configured.getBytes(StandardCharsets.UTF_8);
        }
        String candidate = Base64.getEncoder().encodeToString(ChallengeService.randomKey());
        try {
            String shared = redis.opsForValue().setIfAbsent("waf:challenge:key", candidate)
                    .then(redis.opsForValue().get("waf:challenge:key"))
                    .block(Duration.ofSeconds(3));
            if (shared != null) {
                return Base64.getDecoder().decode(shared);
            }
        } catch (RuntimeException e) {
            log.warn("Redis unavailable: using a local challenge key (passes will not carry over between gateways)");
        }
        return Base64.getDecoder().decode(candidate);
    }
}
