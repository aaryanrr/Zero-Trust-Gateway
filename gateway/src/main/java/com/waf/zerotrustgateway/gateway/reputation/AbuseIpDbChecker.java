package com.waf.zerotrustgateway.gateway.reputation;

import com.waf.zerotrustgateway.core.net.IpAddresses;
import java.net.InetAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Looks up clients that are not on the downloaded blacklist with AbuseIPDB's check API, in the
 * background: the request that triggers a lookup is not delayed, later ones use the cached score.
 * A shared daily budget in Redis keeps all gateways together under the free plan's 1,000 checks.
 */
public final class AbuseIpDbChecker {

    private static final Logger log = LoggerFactory.getLogger(AbuseIpDbChecker.class);

    private final ReactiveStringRedisTemplate redis;
    private final String baseUrl;
    private final String apiKey;
    private final int dailyBudget;
    private final Duration cacheTtl;
    private final HttpClient http = HttpClient.newBuilder()
            .proxy(ProxySelector.getDefault()).connectTimeout(Duration.ofSeconds(10)).build();

    public AbuseIpDbChecker(ReactiveStringRedisTemplate redis, String baseUrl, String apiKey, int dailyBudget,
            Duration cacheTtl) {
        this.redis = redis;
        this.baseUrl = baseUrl;
        this.apiKey = apiKey;
        this.dailyBudget = dailyBudget;
        this.cacheTtl = cacheTtl;
    }

    /** The cached confidence score, or empty if the address has not been looked up yet. */
    public Mono<Integer> cachedScore(InetAddress address) {
        return redis.opsForValue().get(scoreKey(address)).map(Integer::parseInt);
    }

    /** Starts a background lookup unless one is pending or today's budget is spent. */
    public void checkInBackground(InetAddress address) {
        String ip = IpAddresses.toCanonicalString(address);
        String budgetKey = "waf:abuse:budget:" + LocalDate.now(ZoneOffset.UTC);
        redis.opsForValue().setIfAbsent("waf:abuse:pending:" + ip, "1", Duration.ofMinutes(5))
                .filter(Boolean::booleanValue)
                .flatMap(ok -> redis.opsForValue().increment(budgetKey)
                        .flatMap(n -> redis.expire(budgetKey, Duration.ofDays(2)).thenReturn(n)))
                .filter(n -> n <= dailyBudget)
                .flatMap(n -> Mono.fromFuture(http.sendAsync(request(ip), HttpResponse.BodyHandlers.ofString())))
                .flatMap(response -> {
                    if (response.statusCode() != 200) {
                        return Mono.error(new IllegalStateException("HTTP " + response.statusCode()));
                    }
                    JsonNode data = JsonMapper.shared().readTree(response.body()).path("data");
                    int score = data.path("abuseConfidenceScore").asInt(0);
                    return redis.opsForValue().set(scoreKey(address), Integer.toString(score), cacheTtl);
                })
                .subscribe(ok -> { }, e -> log.debug("AbuseIPDB check for {} failed: {}", ip, e.toString()));
    }

    private HttpRequest request(String ip) {
        return HttpRequest.newBuilder(URI.create(baseUrl + "/check?maxAgeInDays=90&ipAddress="
                        + URLEncoder.encode(ip, StandardCharsets.UTF_8)))
                .timeout(Duration.ofSeconds(10))
                .header("Key", apiKey)
                .header("Accept", "application/json")
                .build();
    }

    private static String scoreKey(InetAddress address) {
        return "waf:abuse:" + IpAddresses.toCanonicalString(address);
    }
}
