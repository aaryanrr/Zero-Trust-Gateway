package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.net.Bogons;
import com.waf.zerotrustgateway.core.net.ResolvedClient;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.reputation.AbuseIpDbChecker;
import com.waf.zerotrustgateway.gateway.reputation.FeedService;
import java.time.Duration;
import org.jspecify.annotations.Nullable;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Flags clients found on reputation feeds or with a high AbuseIPDB score. A listing adds a
 * CRITICAL match (5 points) to the request's score, so it blocks on its own in BLOCK mode and is
 * only reported in DETECT mode, like any other rule.
 */
public class ReputationFilter implements GlobalFilter, Ordered {

    private final FeedService feeds;
    private final @Nullable AbuseIpDbChecker abuseIpDb;
    private final com.waf.zerotrustgateway.gateway.ratelimit.RedisHealth health;

    public ReputationFilter(FeedService feeds, @Nullable AbuseIpDbChecker abuseIpDb,
            com.waf.zerotrustgateway.gateway.ratelimit.RedisHealth health) {
        this.feeds = feeds;
        this.abuseIpDb = abuseIpDb;
        this.health = health;
    }

    @Override
    public int getOrder() {
        return WafStage.IP_REPUTATION.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        WafPolicy policy = GatewayAttributes.policy(exchange);
        ResolvedClient client = exchange.getAttribute(WafAttributes.CLIENT);
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.OFF);
        if (policy == null || client == null || mode == WafMode.OFF || GatewayAttributes.allowlisted(exchange)
                || Bogons.isBogon(client.address())) {
            return chain.filter(exchange);
        }
        for (String feed : feeds.matching(client.address(), policy.reputation().disabledFeeds())) {
            GatewayAttributes.addPreMatch(exchange, EngineRules.IP_REPUTATION_FEED.match("CLIENT_IP", feed));
        }
        AbuseIpDbChecker checker = abuseIpDb;
        if (checker == null || policy.reputation().disabledFeeds().contains("abuseipdb-check") || !health.available()) {
            return chain.filter(exchange);
        }
        int minScore = policy.reputation().abuseIpDbMinScore();
        return checker.cachedScore(client.address())
                .timeout(Duration.ofMillis(250))
                .doOnError(e -> health.failed())
                .doOnNext(score -> {
                    if (score >= minScore) {
                        GatewayAttributes.addPreMatch(exchange,
                                EngineRules.IP_ABUSEIPDB.match("CLIENT_IP", "confidence " + score));
                    }
                })
                .switchIfEmpty(Mono.fromRunnable(() -> checker.checkInBackground(client.address())))
                .onErrorResume(e -> Mono.empty())
                .then(Mono.defer(() -> chain.filter(exchange)));
    }
}
