package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.ratelimit.RateLimiter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Enforces bans and rate limits (in DETECT mode too: they protect availability, not just
 * against payloads). A banned client gets 403; a client over a limit gets 429 with Retry-After.
 */
public class RateLimitFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);
    private static final long WARN_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

    private final RateLimiter limiter;
    private final WafBlocking blocking;
    private final com.waf.zerotrustgateway.gateway.ratelimit.RedisHealth health;
    private final AtomicLong lastWarning = new AtomicLong(System.nanoTime() - WARN_INTERVAL_NANOS);

    public RateLimitFilter(RateLimiter limiter, WafBlocking blocking,
            com.waf.zerotrustgateway.gateway.ratelimit.RedisHealth health) {
        this.limiter = limiter;
        this.blocking = blocking;
        this.health = health;
    }

    @Override
    public int getOrder() {
        return WafStage.RATE_LIMIT.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        WafPolicy policy = GatewayAttributes.policy(exchange);
        String subject = exchange.getAttribute(GatewayAttributes.SUBJECT);
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.OFF);
        if (policy == null || subject == null || mode == WafMode.OFF || GatewayAttributes.allowlisted(exchange)
                || !policy.rateLimit().enabled()) {
            return chain.filter(exchange);
        }
        String method = exchange.getRequest().getMethod().name();
        String path = exchange.getRequest().getURI().getRawPath();
        List<RateLimiter.Counter> counters = new ArrayList<>();
        for (RateLimitRule rule : policy.rateLimit().rules()) {
            if (rule.appliesTo(method, path)) {
                counters.add(new RateLimiter.Counter(rule, counterKey(rule, subject, exchange, path)));
            }
        }
        Mono<RateLimiter.Result> check = health.available()
                ? limiter.check(subject, counters).timeout(Duration.ofMillis(500)).doOnError(e -> health.failed())
                : Mono.error(new IllegalStateException("Redis marked unavailable"));
        return check
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .onErrorResume(e -> {
                    warn(e);
                    return Mono.just(Optional.empty());
                })
                .flatMap(outcome -> {
                    if (outcome.isEmpty()) {
                        return policy.rateLimit().failOpen()
                                ? chain.filter(exchange)
                                : WafResponses.reject(exchange, HttpStatus.SERVICE_UNAVAILABLE);
                    }
                    RateLimiter.Result result = outcome.get();
                    return switch (result.outcome()) {
                        case ALLOWED -> chain.filter(exchange);
                        case BANNED -> blocking.reject(exchange, HttpStatus.FORBIDDEN,
                                EngineRules.IP_BANNED.match("CLIENT",
                                        subject + " (" + result.retryAfterMillis() / 1000 + "s left)"), false);
                        case LIMITED -> limited(exchange, result);
                    };
                });
    }

    private Mono<Void> limited(ServerWebExchange exchange, RateLimiter.Result result) {
        RateLimitRule rule = result.rule();
        long retryAfter = Math.max(1, (result.retryAfterMillis() + 999) / 1000);
        exchange.getResponse().getHeaders().set("Retry-After", Long.toString(retryAfter));
        RuleMatch match = EngineRules.RATE_LIMIT_EXCEEDED.match("RATE_LIMIT:" + rule.id(),
                rule.limit() + " per " + rule.windowSeconds() + "s");
        if (rule.action() == RateLimitRule.Action.BAN) {
            blocking.banNow(exchange, rule.banSeconds(), "rate limit " + rule.id());
        }
        return blocking.reject(exchange, HttpStatus.TOO_MANY_REQUESTS, match, rule.action() != RateLimitRule.Action.BAN);
    }

    static String counterKey(RateLimitRule rule, String subject, ServerWebExchange exchange, String path) {
        String base = "waf:rl:" + rule.id() + ":";
        String key = rule.key().toUpperCase(Locale.ROOT);
        if (key.equals("IP_PATH")) {
            return base + subject + ":" + hash(path);
        }
        if (key.startsWith("HEADER:")) {
            String value = exchange.getRequest().getHeaders().getFirst(rule.key().substring(7).strip());
            // Hash so that API keys never end up in Redis in the clear.
            return value == null || value.isBlank() ? base + subject : base + "h:" + hash(value);
        }
        return base + subject;
    }

    private static String hash(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void warn(Throwable error) {
        long now = System.nanoTime();
        long last = lastWarning.get();
        if (now - last >= WARN_INTERVAL_NANOS && lastWarning.compareAndSet(last, now)) {
            log.warn("Rate limiting unavailable (Redis): {}", error.toString());
        }
    }
}
