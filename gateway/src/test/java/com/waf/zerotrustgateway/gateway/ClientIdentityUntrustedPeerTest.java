package com.waf.zerotrustgateway.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;

/** No trusted proxies: the test client at 127.0.0.1 is an ordinary, untrusted client. */
@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ClientIdentityUntrustedPeerTest {

    private static final EchoUpstream UPSTREAM = new EchoUpstream();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("WAF_UPSTREAM_URI", UPSTREAM::uri);
        registry.add("waf.trusted-proxies", () -> "");
        registry.add("management.server.port", () -> "0");
        registry.add("waf.events.redis-stream.enabled", () -> "false");
    }

    @AfterAll
    static void stopUpstream() {
        UPSTREAM.close();
    }

    @LocalServerPort
    int port;

    private WebTestClient client() {
        return WebTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port).build();
    }

    @Test
    void spoofedForwardingHeadersNeverReachUpstream() {
        EntityExchangeResult<String> result = client().get().uri("/api/v1/supplements?search=x")
                .header("X-Forwarded-For", "8.8.8.8")
                .header("X-Real-IP", "8.8.8.8")
                .header("Forwarded", "for=8.8.8.8;proto=https")
                .header("True-Client-IP", "8.8.8.8")
                .header("CF-Connecting-IP", "8.8.8.8")
                .header("X-Forwarded-Proto", "https")
                .header("X-Request-Id", "0123456789abcdef0123456789abcdef")
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).returnResult();

        Map<String, String> upstream = EchoUpstream.parse(result.getResponseBody());
        assertThat(upstream).containsEntry("x-forwarded-for", "127.0.0.1")
                .containsEntry("x-real-ip", "127.0.0.1")
                .containsEntry("x-forwarded-proto", "http")
                .doesNotContainKeys("forwarded", "true-client-ip", "cf-connecting-ip");
        assertThat(upstream.get("x-request-id")).isNotEqualTo("0123456789abcdef0123456789abcdef");
    }

    @Test
    void gatewayRequestIdOverridesUpstreamOne() {
        client().get().uri("/api/v1/supplements")
                .exchange()
                .expectHeader().value("X-Request-Id", id -> assertThat(id).matches("[0-9a-f]{32}"))
                .expectHeader().values("X-Request-Id", ids -> assertThat(ids).hasSize(1));
    }

    @Test
    void pathsOutsideProtectedRoutesAreNotForwarded() {
        client().get().uri("/actuator/health").exchange().expectStatus().isNotFound();
        client().get().uri("/admin").exchange().expectStatus().isNotFound();
    }
}
