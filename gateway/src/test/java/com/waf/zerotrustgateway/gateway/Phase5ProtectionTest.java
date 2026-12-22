package com.waf.zerotrustgateway.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;

/** Honeypots, User-Agent, browser challenge, JWT, OpenAPI and response protection. */
@ActiveProfiles("test")
@EnabledIf("com.waf.zerotrustgateway.gateway.RedisTestSupport#available")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class Phase5ProtectionTest {

    private static final EchoUpstream UPSTREAM = new EchoUpstream();
    private static final String SECRET = "test-secret-test-secret-test-secret-0123";
    private static final String NET = "100." + ThreadLocalRandom.current().nextInt(64, 128) + ".";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        RedisTestSupport.register(registry);
        registry.add("WAF_UPSTREAM_URI", UPSTREAM::uri);
        registry.add("waf.mode", () -> "BLOCK");
        registry.add("waf.trusted-proxies", () -> "127.0.0.1");
        registry.add("management.server.port", () -> "0");
        registry.add("waf.bot.honeypot-paths", () -> "/.env,/wp-login.php");
        registry.add("waf.bot.challenge-path-prefixes", () -> "/api/v1/login");
        registry.add("waf.bot.challenge-difficulty", () -> "8");
        registry.add("waf.bot.block-empty-user-agent", () -> "true");
        registry.add("waf.jwt.protected-api.secret", () -> SECRET);
        registry.add("waf.jwt.protected-api.issuer", () -> "https://auth.test/");
        registry.add("waf.jwt.protected-api.exclude-paths", () -> "/api/v1/public,/api/v1/login,/api/v1/leak");
        registry.add("waf.openapi.protected-api.spec", () -> "classpath:openapi-test.yaml");
        registry.add("waf.response.data-leak-action", () -> "MASK");
    }

    @LocalServerPort
    int port;

    private WebTestClient client() {
        return WebTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port).build();
    }

    private static String ip(int host) {
        return NET + host + "." + ThreadLocalRandom.current().nextInt(1, 250);
    }

    @Test
    void honeypotBansTheClientEverywhere() {
        String ip = ip(1);
        client().get().uri("/.env").header("X-Forwarded-For", ip).header("User-Agent", "scanner")
                .exchange().expectStatus().isForbidden();
        // Banned now, also on the real API.
        client().get().uri("/api/v1/public/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isForbidden();
    }

    @Test
    void unknownPathsGetNotFoundAfterInspection() {
        client().get().uri("/nothing-here").header("X-Forwarded-For", ip(2)).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isNotFound();
        client().get().uri("/nothing-here?q=1' UNION SELECT password FROM users--").header("X-Forwarded-For", ip(2))
                .header("User-Agent", "Mozilla/5.0").exchange().expectStatus().isForbidden();
    }

    @Test
    void requestsWithoutUserAgentAreRefused() {
        client().get().uri("/api/v1/public/items").header("X-Forwarded-For", ip(3)).header("User-Agent", "")
                .exchange().expectStatus().isForbidden();
    }

    @Test
    void browsersSolveTheChallengeAndGetAPass() throws Exception {
        String ip = ip(4);
        // An API call without a pass is refused; a browser gets the challenge page.
        client().post().uri("/api/v1/login").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isForbidden();
        String page = client().get().uri("/api/v1/login?next=1").header("X-Forwarded-For", ip)
                .header("User-Agent", "Mozilla/5.0").accept(MediaType.TEXT_HTML)
                .exchange().expectStatus().isForbidden()
                .expectHeader().valueMatches("Content-Security-Policy", ".*script-src 'nonce-.*")
                .expectBody(String.class).returnResult().getResponseBody();
        Matcher m = Pattern.compile("var C=\"([^\"]+)\",D=(\\d+)").matcher(page);
        assertThat(m.find()).isTrue();
        String challenge = m.group(1);
        String nonce = solve(challenge, Integer.parseInt(m.group(2)));

        // A wrong answer fails; so does a right answer from another client.
        client().post().uri("/__waf/challenge").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .body(BodyInserters.fromFormData("challenge", challenge).with("nonce", "wrong").with("return", "/"))
                .exchange().expectStatus().isForbidden();
        client().post().uri("/__waf/challenge").header("X-Forwarded-For", ip(5)).header("User-Agent", "Mozilla/5.0")
                .body(BodyInserters.fromFormData("challenge", challenge).with("nonce", nonce).with("return", "/"))
                .exchange().expectStatus().isForbidden();

        EntityExchangeResult<byte[]> solved = client().post().uri("/__waf/challenge").header("X-Forwarded-For", ip)
                .header("User-Agent", "Mozilla/5.0")
                .body(BodyInserters.fromFormData("challenge", challenge).with("nonce", nonce)
                        .with("return", "https://evil.example/"))
                .exchange().expectStatus().isSeeOther()
                .expectHeader().valueEquals(HttpHeaders.LOCATION, "/") // no open redirect
                .expectBody().returnResult();
        ResponseCookie pass = solved.getResponseCookies().getFirst("__waf_pass");
        assertThat(pass).isNotNull();
        assertThat(pass.isHttpOnly()).isTrue();

        String echoed = client().post().uri("/api/v1/login").header("X-Forwarded-For", ip)
                .header("User-Agent", "Mozilla/5.0").cookie("__waf_pass", pass.getValue()).cookie("other", "kept")
                .exchange().expectStatus().isOk().expectBody(String.class).returnResult().getResponseBody();
        assertThat(EchoUpstream.parse(echoed).get("cookie")).isEqualTo("other=kept");
        // The pass is tied to the client that earned it.
        client().post().uri("/api/v1/login").header("X-Forwarded-For", ip(6)).header("User-Agent", "Mozilla/5.0")
                .cookie("__waf_pass", pass.getValue()).exchange().expectStatus().isForbidden();
    }

    @Test
    void jwtIsRequiredAndItsSubjectIsPassedOn() throws Exception {
        String ip = ip(7);
        client().get().uri("/api/v1/private/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isUnauthorized().expectHeader().exists(HttpHeaders.WWW_AUTHENTICATE);
        String expired = token("alice", "https://auth.test/", Instant.now().minusSeconds(600));
        client().get().uri("/api/v1/private/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .header("Authorization", "Bearer " + expired).exchange().expectStatus().isUnauthorized();
        String wrongIssuer = token("alice", "https://evil.test/", Instant.now().plusSeconds(600));
        client().get().uri("/api/v1/private/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .header("Authorization", "Bearer " + wrongIssuer).exchange().expectStatus().isUnauthorized();
        // alg=none must never pass.
        String none = "eyJhbGciOiJub25lIn0." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"sub\":\"alice\",\"iss\":\"https://auth.test/\",\"exp\":" + (Instant.now().getEpochSecond() + 600) + "}")
                        .getBytes(StandardCharsets.UTF_8)) + ".";
        client().get().uri("/api/v1/private/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .header("Authorization", "Bearer " + none).exchange().expectStatus().isUnauthorized();

        String good = token("alice", "https://auth.test/", Instant.now().plusSeconds(600));
        String echoed = client().get().uri("/api/v1/private/items").header("X-Forwarded-For", ip)
                .header("User-Agent", "Mozilla/5.0").header("Authorization", "Bearer " + good)
                .header("X-Auth-Subject", "admin") // spoofed: must be replaced
                .exchange().expectStatus().isOk().expectBody(String.class).returnResult().getResponseBody();
        assertThat(EchoUpstream.parse(echoed).get("x-auth-subject")).isEqualTo("alice");
        // Excluded paths need no token.
        client().get().uri("/api/v1/public/items?limit=5").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isOk();
    }

    @Test
    void openApiAllowsOnlyWhatTheSpecDescribes() throws Exception {
        String ip = ip(8);
        String good = token("bob", "https://auth.test/", Instant.now().plusSeconds(600));
        client().get().uri("/api/v1/public/items?limit=500").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isForbidden();
        client().get().uri("/api/v1/public/secret-admin").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isForbidden();
        client().post().uri("/api/v1/private/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .header("Authorization", "Bearer " + good).contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"name\":\"x\",\"role\":\"admin\"}").exchange().expectStatus().isForbidden();
        client().post().uri("/api/v1/private/items").header("X-Forwarded-For", ip).header("User-Agent", "Mozilla/5.0")
                .header("Authorization", "Bearer " + good).contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"name\":\"x\"}").exchange().expectStatus().isOk();
    }

    @Test
    void responsesAreHardenedAndCardNumbersMasked() {
        client().get().uri("/api/v1/leak/card").header("X-Forwarded-For", ip(9)).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().isOk()
                .expectHeader().doesNotExist("Server")
                .expectHeader().doesNotExist("X-Powered-By")
                .expectHeader().valueEquals("X-Content-Type-Options", "nosniff")
                .expectHeader().valueEquals("X-Frame-Options", "SAMEORIGIN")
                .expectBody(String.class).isEqualTo("{\"name\":\"Ann\",\"card\":\"**** **** **** 1111\"}");
        // Stack traces are logged (action MASK only changes card numbers).
        client().get().uri("/api/v1/leak/trace").header("X-Forwarded-For", ip(9)).header("User-Agent", "Mozilla/5.0")
                .exchange().expectStatus().is5xxServerError();
    }

    private static String token(String subject, String issuer, Instant expires) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder()
                .subject(subject).issuer(issuer).expirationTime(Date.from(expires)).build());
        jwt.sign(new MACSigner(SECRET.getBytes(StandardCharsets.UTF_8)));
        return jwt.serialize();
    }

    private static String solve(String challenge, int difficulty) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        for (long n = 0; ; n++) {
            String nonce = Long.toString(n, 36);
            byte[] h = sha.digest((challenge + ":" + nonce).getBytes(StandardCharsets.UTF_8));
            int bits = 0;
            for (byte b : h) {
                if (b == 0) {
                    bits += 8;
                    continue;
                }
                bits += Integer.numberOfLeadingZeros(b & 0xFF) - 24;
                break;
            }
            if (bits >= difficulty) {
                return nonce;
            }
        }
    }

    @SuppressWarnings("unused")
    private static Map<String, String> none() {
        return Map.of();
    }
}
