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

/** The test client connects from 127.0.0.1, which this context treats as the trusted nginx. */
@org.springframework.test.context.ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ClientIdentityTrustedProxyTest {

    private static final EchoUpstream UPSTREAM = new EchoUpstream();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("WAF_UPSTREAM_URI", UPSTREAM::uri);
        registry.add("waf.trusted-proxies", () -> "127.0.0.1");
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
    void takesClientFromHeaderAppendedByTrustedProxy() {
        // What nginx sends when the attacker supplied "X-Forwarded-For: 8.8.8.8":
        // the forged entry first, then the real client appended by nginx.
        EntityExchangeResult<String> result = client().get().uri("/api/v1/supplements")
                .header("X-Forwarded-For", "8.8.8.8, 203.0.113.9")
                .header("X-Forwarded-Proto", "https")
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).returnResult();

        Map<String, String> upstream = EchoUpstream.parse(result.getResponseBody());
        assertThat(upstream).containsEntry("x-forwarded-for", "203.0.113.9")
                .containsEntry("x-real-ip", "203.0.113.9")
                .containsEntry("x-forwarded-proto", "https");
    }

    @Test
    void keepsValidRequestIdFromTrustedProxy() {
        String nginxId = "0123456789abcdef0123456789abcdef";
        EntityExchangeResult<String> result = client().get().uri("/api/v1/supplements")
                .header("X-Request-Id", nginxId)
                .exchange()
                .expectStatus().isOk()
                .expectHeader().valueEquals("X-Request-Id", nginxId)
                .expectBody(String.class).returnResult();

        assertThat(EchoUpstream.parse(result.getResponseBody())).containsEntry("x-request-id", nginxId);
    }

    @Test
    void replacesUnsafeRequestId() {
        EntityExchangeResult<String> result = client().get().uri("/api/v1/supplements")
                .header("X-Request-Id", "<script>alert(1)</script>")
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).returnResult();

        String responseId = result.getResponseHeaders().getFirst("X-Request-Id");
        assertThat(responseId).matches("[0-9a-f]{32}");
        assertThat(EchoUpstream.parse(result.getResponseBody())).containsEntry("x-request-id", responseId);
    }

    @Test
    void ignoresUnknownProtoValues() {
        EntityExchangeResult<String> result = client().get().uri("/api/v1/supplements")
                .header("X-Forwarded-Proto", "javascript")
                .exchange()
                .expectStatus().isOk()
                .expectBody(String.class).returnResult();

        assertThat(EchoUpstream.parse(result.getResponseBody())).containsEntry("x-forwarded-proto", "http");
    }
}
