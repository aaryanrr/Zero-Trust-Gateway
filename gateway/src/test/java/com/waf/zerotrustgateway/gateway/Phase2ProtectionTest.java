package com.waf.zerotrustgateway.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.config.LiveConfigCodec;
import java.time.Duration;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

/**
 * Allow/deny lists, rate limits, bans, geo, feeds, AbuseIPDB and live config, against a real
 * Redis. The test client is the trusted proxy, so X-Forwarded-For picks the client address.
 */
@ActiveProfiles("test")
@EnabledIf("com.waf.zerotrustgateway.gateway.RedisTestSupport#available")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class Phase2ProtectionTest {

    private static final EchoUpstream UPSTREAM = new EchoUpstream();
    /** Stands in for the feed servers and the AbuseIPDB API. */
    private static final DisposableServer FEEDS = HttpServer.create().host("127.0.0.1").port(0)
            .route(r -> r
                    .get("/feed.txt", (req, res) -> res.sendString(reactor.core.publisher.Mono.just(
                            "# test feed\n45.143.200.0/22\n10.0.0.0/8\n")))
                    .get("/abuse/blacklist", (req, res) -> "test-key".equals(req.requestHeaders().get("Key"))
                            ? res.sendString(reactor.core.publisher.Mono.just("9.9.9.1\n"))
                            : res.status(401).send())
                    .get("/abuse/check", (req, res) -> res.header("Content-Type", "application/json")
                            .sendString(reactor.core.publisher.Mono.just("{\"data\":{\"abuseConfidenceScore\":"
                                    + (req.uri().contains("ipAddress=77.") ? 100 : 0) + "}}"))))
            .bindNow();
    /** A random /16 inside 100.64.0.0/10, which no geo or feed data covers. */
    private static final String NET = "100." + ThreadLocalRandom.current().nextInt(64, 128) + ".";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        RedisTestSupport.register(registry);
        registry.add("WAF_UPSTREAM_URI", UPSTREAM::uri);
        registry.add("waf.mode", () -> "BLOCK");
        registry.add("waf.trusted-proxies", () -> "127.0.0.1");
        registry.add("management.server.port", () -> "0");
        registry.add("waf.ip-lists.deny", () -> "198.51.100.0/24");
        registry.add("waf.ip-lists.allow", () -> NET + "250.1");
        String rules = "waf.rate-limit.rules";
        registry.add(rules + "[0].id", () -> "tight");
        registry.add(rules + "[0].path-prefix", () -> "/api/v1/limited");
        registry.add(rules + "[0].limit", () -> "3");
        registry.add(rules + "[0].window-seconds", () -> "60");
        registry.add(rules + "[1].id", () -> "login");
        registry.add(rules + "[1].path-prefix", () -> "/api/v1/auth/login");
        registry.add(rules + "[1].methods", () -> "POST");
        registry.add(rules + "[1].limit", () -> "2");
        registry.add(rules + "[1].window-seconds", () -> "60");
        registry.add(rules + "[1].action", () -> "BAN");
        registry.add(rules + "[1].ban-seconds", () -> "60");
        registry.add("waf.auto-ban.strike-threshold", () -> "3");
        registry.add("waf.geo.country-db", () -> "src/test/resources/geo/GeoIP2-Country-Test.mmdb");
        registry.add("waf.geo.asn-db", () -> "src/test/resources/geo/GeoLite2-ASN-Test.mmdb");
        registry.add("waf.geo.blocked-countries", () -> "GB");
        registry.add("waf.geo.blocked-asns", () -> "1221");
        String base = "http://127.0.0.1:" + FEEDS.port();
        registry.add("waf.reputation.feeds[0].name", () -> "test-feed");
        registry.add("waf.reputation.feeds[0].url", () -> base + "/feed.txt");
        registry.add("waf.reputation.cache-dir", () -> "build/test-feeds-" + System.nanoTime());
        registry.add("waf.reputation.abuseipdb.api-key", () -> "test-key");
        registry.add("waf.reputation.abuseipdb.base-url", () -> base + "/abuse");
        registry.add("waf.live-config.enabled", () -> "true");
        registry.add("waf.live-config.poll-interval", () -> "1s");
    }

    @AfterAll
    static void stop() {
        UPSTREAM.close();
        FEEDS.disposeNow();
    }

    @LocalServerPort
    int port;

    @Autowired
    ReactiveStringRedisTemplate redis;

    private static boolean flushed;

    @org.junit.jupiter.api.BeforeEach
    void cleanTestDatabase() {
        if (!flushed) {
            // Database 15 is reserved for tests (application-test.yml).
            redis.execute(connection -> connection.serverCommands().flushDb()).blockLast();
            flushed = true;
        }
    }

    private WebTestClient client() {
        return WebTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port)
                .responseTimeout(Duration.ofSeconds(10)).build();
    }

    private int get(String path, String clientIp) {
        return client().get().uri(path).header("X-Forwarded-For", clientIp).exchange()
                .returnResult(String.class).getStatus().value();
    }

    private static void eventually(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(200);
        }
        assertThat(condition.getAsBoolean()).as("condition within 15s").isTrue();
    }

    @Test
    void denyListBlocks() {
        assertThat(get("/api/v1/supplements", "198.51.100.20")).isEqualTo(403);
        assertThat(get("/api/v1/supplements", NET + "1.1")).isEqualTo(200);
    }

    @Test
    void rateLimitAnswers429WithRetryAfter() {
        String ip = NET + "2." + ThreadLocalRandom.current().nextInt(1, 250);
        for (int i = 0; i < 3; i++) {
            assertThat(get("/api/v1/limited", ip)).isEqualTo(200);
        }
        client().get().uri("/api/v1/limited").header("X-Forwarded-For", ip).exchange()
                .expectStatus().isEqualTo(429)
                .expectHeader().exists("Retry-After");
        // Other paths are not limited by this rule.
        assertThat(get("/api/v1/supplements", ip)).isEqualTo(200);
    }

    @Test
    void allowListedClientIsNotRateLimited() {
        for (int i = 0; i < 6; i++) {
            assertThat(get("/api/v1/limited", NET + "250.1")).isEqualTo(200);
        }
    }

    @Test
    void loginFloodBansTheClient() throws InterruptedException {
        String ip = NET + "3.1";
        for (int i = 0; i < 2; i++) {
            client().post().uri("/api/v1/auth/login").header("X-Forwarded-For", ip)
                    .contentType(MediaType.APPLICATION_JSON).bodyValue("{\"username\":\"a\",\"password\":\"b\"}")
                    .exchange().expectStatus().isOk();
        }
        client().post().uri("/api/v1/auth/login").header("X-Forwarded-For", ip)
                .contentType(MediaType.APPLICATION_JSON).bodyValue("{}")
                .exchange().expectStatus().isEqualTo(429);
        eventually(() -> get("/api/v1/supplements", ip) == 403);
        assertThat(redis.hasKey(LiveConfigCodec.BAN_PREFIX + ip).block()).isTrue();
    }

    @Test
    void repeatedAttacksTriggerAutoBan() throws InterruptedException {
        String ip = NET + "4.1";
        assertThat(get("/api/v1/supplements", ip)).isEqualTo(200);
        for (int i = 0; i < 3; i++) {
            assertThat(get("/api/v1/supplements?search=1%27%20OR%20%271%27=%271", ip)).isEqualTo(403);
        }
        eventually(() -> get("/api/v1/supplements", ip) == 403);
    }

    @Test
    void geoBlocksCountryAndAsn() {
        assertThat(get("/api/v1/supplements", "81.2.69.142")).isEqualTo(403);
        assertThat(get("/api/v1/supplements", "1.128.0.1")).isEqualTo(403);
        assertThat(get("/api/v1/supplements", "149.101.100.1")).isEqualTo(200);
    }

    @Test
    void reputationFeedBlocksListedClients() throws InterruptedException {
        eventually(() -> get("/api/v1/supplements", "45.143.200.9") == 403);
        assertThat(get("/api/v1/supplements", "45.143.204.1")).isEqualTo(200);
    }

    @Test
    void abuseIpDbBlacklistAndCheck() throws InterruptedException {
        eventually(() -> get("/api/v1/supplements", "9.9.9.1") == 403);
        String ip = "77." + ThreadLocalRandom.current().nextInt(0, 250) + "." + ThreadLocalRandom.current().nextInt(0, 250) + ".7";
        assertThat(get("/api/v1/supplements", ip)).isEqualTo(200); // first request triggers the lookup
        eventually(() -> get("/api/v1/supplements", ip) == 403);
    }

    @Test
    void liveConfigFromAdminIsApplied() throws InterruptedException {
        String ip = NET + "5.5";
        assertThat(get("/api/v1/supplements", ip)).isEqualTo(200);
        String json = "{\"version\":42,\"updatedBy\":\"test\",\"denyList\":[{\"cidr\":\"" + ip + "\"}]}";
        redis.opsForValue().set(LiveConfigCodec.KEY, json).block();
        redis.convertAndSend(LiveConfigCodec.CHANNEL, "42").block();
        try {
            eventually(() -> get("/api/v1/supplements", ip) == 403);
            eventually(() -> {
                var keys = redis.keys(LiveConfigCodec.GATEWAY_STATUS_PREFIX + "*").collectList().block();
                return keys != null && keys.stream().anyMatch(k -> {
                    String status = redis.opsForValue().get(k).block();
                    return status != null && status.contains("\"configVersion\":42");
                });
            });
        } finally {
            redis.delete(LiveConfigCodec.KEY).block();
        }
    }
}
