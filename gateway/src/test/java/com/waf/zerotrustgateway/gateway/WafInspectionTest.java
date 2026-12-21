package com.waf.zerotrustgateway.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

/** The gateway in BLOCK mode, with a DETECT-mode route, an exclusion and a small body limit. */
@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class WafInspectionTest {

    private static final EchoUpstream UPSTREAM = new EchoUpstream();
    private static final String ROUTES = "spring.cloud.gateway.server.webflux.routes";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add(ROUTES + "[0].id", () -> "protected-api");
        registry.add(ROUTES + "[0].uri", UPSTREAM::uri);
        registry.add(ROUTES + "[0].predicates[0]", () -> "Path=/api/v1/**");
        registry.add(ROUTES + "[1].id", () -> "detect-api");
        registry.add(ROUTES + "[1].uri", UPSTREAM::uri);
        registry.add(ROUTES + "[1].predicates[0]", () -> "Path=/detect/**");
        registry.add("waf.mode", () -> "BLOCK");
        registry.add("waf.routes.detect-api.mode", () -> "DETECT");
        registry.add("waf.max-body-bytes", () -> "2048");
        registry.add("waf.exclusions[0].rule-ids", () -> "150100,150141");
        registry.add("waf.exclusions[0].path-prefix", () -> "/api/v1/supplements/reviews");
        registry.add("waf.exclusions[0].targets", () -> "ARGS:review");
        registry.add("waf.events.redis-stream.enabled", () -> "false");
        registry.add("waf.trusted-proxies", () -> "127.0.0.1");
        registry.add("management.server.port", () -> "0");
    }

    @AfterAll
    static void stopUpstream() {
        UPSTREAM.close();
    }

    @LocalServerPort
    int port;

    @Autowired
    MeterRegistry meters;

    private WebTestClient client() {
        return WebTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port).build();
    }

    @Test
    void blocksSqlInjectionWithoutRevealingTheRule() {
        String body = client().get()
                .uri(b -> b.path("/api/v1/supplements").queryParam("search", "{q}").build("1' OR '1'='1"))
                .exchange()
                .expectStatus().isForbidden()
                .expectHeader().contentType(MediaType.APPLICATION_JSON)
                .expectHeader().exists("X-Request-Id")
                .expectBody(String.class).returnResult().getResponseBody();
        assertThat(body).contains("Request blocked by WAF").contains("requestId").doesNotContain("140100");
        assertThat(meters.counter("waf.events", "action", "BLOCKED", "route", "protected-api").count())
                .isPositive();
    }

    @Test
    void blocksXssInJsonBody() {
        client().post().uri("/api/v1/supplements/other")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"review\":\"<script>alert(1)</script>\"}")
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void forwardsBenignBodyUnchanged() {
        String json = "{\"review\":\"Great whey, mixes well.\\nWould buy again!\",\"stars\":5}";
        String body = client().post().uri("/api/v1/supplements/reviews")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(json)
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).returnResult().getResponseBody();
        assertThat(EchoUpstream.parse(body)).containsEntry("@body", json);
    }

    @Test
    void refusesOversizedBodyWith413() {
        client().post().uri("/api/v1/supplements/reviews")
                .contentType(MediaType.TEXT_PLAIN)
                .bodyValue("a".repeat(4096))
                .exchange()
                .expectStatus().isEqualTo(413);
    }

    @Test
    void detectModeRouteForwardsAttacks() {
        client().get()
                .uri(b -> b.path("/detect/search").queryParam("q", "{q}").build("1' OR '1'='1"))
                .exchange()
                .expectStatus().isOk();
        assertThat(meters.counter("waf.events", "action", "DETECTED", "route", "detect-api").count())
                .isPositive();
    }

    @Test
    void exclusionAppliesOnlyToItsPathAndVariable() {
        client().post().uri("/api/v1/supplements/reviews")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"review\":\"<script>alert(1)</script>\"}")
                .exchange()
                .expectStatus().isOk();
        client().post().uri("/api/v1/supplements/reviews")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"title\":\"<script>alert(1)</script>\"}")
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void blocksDisallowedMethod() {
        client().method(HttpMethod.valueOf("PROPFIND")).uri("/api/v1/supplements")
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void blocksScannerUserAgent() {
        client().get().uri("/api/v1/supplements")
                .header("User-Agent", "sqlmap/1.7.2#stable (https://sqlmap.org)")
                .exchange()
                .expectStatus().isForbidden();
    }
}
