package com.waf.zerotrustgateway.admin;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.admin.security.Totp;
import com.waf.zerotrustgateway.core.config.LiveConfigCodec;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The admin API end to end, as the UI uses it, against real PostgreSQL and Redis. */
@EnabledIf("com.waf.zerotrustgateway.admin.TestInfra#available")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AdminApiTest {

    private static final String COOKIE = "waf_admin";
    private static final String INITIAL = "Initial-Passw0rd-123";
    private static final String CHANGED = "Changed-Passw0rd-456!";
    private static final Totp TOTP = new Totp(Clock.systemUTC());

    /** Stands in for Slack: keeps what the alert service posts. */
    static final java.util.concurrent.CopyOnWriteArrayList<String> WEBHOOK_POSTS = new java.util.concurrent.CopyOnWriteArrayList<>();
    static final reactor.netty.DisposableServer WEBHOOK = reactor.netty.http.server.HttpServer.create()
            .host("127.0.0.1").port(0)
            .route(r -> r.post("/hook", (req, res) -> req.receive().aggregate().asString()
                    .doOnNext(WEBHOOK_POSTS::add).then(res.status(200).send())))
            .bindNow();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        TestInfra.register(registry);
        registry.add("admin.alerts.webhook-url", () -> "http://127.0.0.1:" + WEBHOOK.port() + "/hook");
        registry.add("admin.alerts.interval", () -> "1s");
        registry.add("admin.alerts.panel-url", () -> "https://waf.example");
        registry.add("admin.initial-admin-password", () -> INITIAL);
        registry.add("admin.cookie-secure", () -> "false");
        registry.add("admin.secret-key", () -> "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=");
    }

    @LocalServerPort
    int port;

    @Autowired
    ReactiveStringRedisTemplate redis;

    /** One signed-in browser. */
    final class Browser {
        String token;
        String csrf;

        WebTestClient.RequestHeadersSpec<?> get(String uri) {
            return client().get().uri(uri).cookie(COOKIE, token == null ? "" : token);
        }

        WebTestClient.RequestHeadersSpec<?> send(HttpMethod method, String uri, Object body) {
            var spec = client().method(method).uri(uri).cookie(COOKIE, token == null ? "" : token)
                    .header("X-CSRF-Token", csrf == null ? "" : csrf);
            return body == null ? spec : spec.contentType(MediaType.APPLICATION_JSON).bodyValue(body);
        }

        JsonNode json(EntityExchangeResult<byte[]> result) {
            ResponseCookie cookie = result.getResponseCookies().getFirst(COOKIE);
            if (cookie != null && !cookie.getValue().isEmpty()) {
                token = cookie.getValue();
            }
            JsonNode node = JsonMapper.shared().readTree(result.getResponseBody());
            if (node.has("csrfToken")) {
                csrf = node.get("csrfToken").asString();
            }
            return node;
        }

        JsonNode ok(WebTestClient.RequestHeadersSpec<?> spec) {
            return json(spec.exchange().expectStatus().is2xxSuccessful().expectBody().returnResult());
        }

        int status(WebTestClient.RequestHeadersSpec<?> spec) {
            return spec.exchange().returnResult(byte[].class).getStatus().value();
        }

        JsonNode login(String user, String password) {
            return ok(client().post().uri("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(Map.of("username", user, "password", password)));
        }

        /** Password, then TOTP enrolment or code; returns the TOTP secret. */
        String signIn(String user, String password, String secret) {
            JsonNode step = login(user, password);
            if (step.get("next").asString().equals("TOTP_SETUP")) {
                secret = ok(get("/api/auth/totp/setup")).get("secret").asString();
                ok(send(HttpMethod.POST, "/api/auth/totp/setup",
                        Map.of("code", TOTP.codeAt(secret, TOTP.currentStep()))));
            } else {
                // A step not used before: the current one may have been used by the last sign-in.
                ok(send(HttpMethod.POST, "/api/auth/totp", Map.of("code", TOTP.codeAt(secret, TOTP.currentStep() + 1))));
            }
            return secret;
        }
    }

    private WebTestClient client() {
        return WebTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port).build();
    }

    private final Browser admin = new Browser();
    private String adminSecret;

    @BeforeAll
    void cleanRedis() {
        redis.execute(c -> c.serverCommands().flushDb()).blockLast();
    }

    @Test
    @Order(1)
    void apiNeedsSignIn() {
        client().get().uri("/api/config").exchange().expectStatus().isUnauthorized();
        client().get().uri("/api/health").exchange().expectStatus().isOk()
                .expectHeader().valueEquals("X-Frame-Options", "DENY")
                .expectHeader().exists("Content-Security-Policy");
    }

    @Test
    @Order(2)
    void wrongPasswordIsRejectedWithoutRevealingUsers() {
        Browser b = new Browser();
        String unknown = client().post().uri("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("username", "nobody", "password", "x")).exchange()
                .expectStatus().isUnauthorized().expectBody(String.class).returnResult().getResponseBody();
        String wrong = client().post().uri("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("username", "admin", "password", "wrong-password")).exchange()
                .expectStatus().isUnauthorized().expectBody(String.class).returnResult().getResponseBody();
        assertThat(unknown).isEqualTo(wrong);
        assertThat(b.token).isNull();
    }

    @Test
    @Order(3)
    void firstSignInRequiresTotpEnrolmentAndPasswordChange() {
        JsonNode step = admin.login("admin", INITIAL);
        assertThat(step.get("next").asString()).isEqualTo("TOTP_SETUP");
        // Password alone does not open the API.
        assertThat(admin.status(admin.get("/api/config"))).isEqualTo(401);
        JsonNode setup = admin.ok(admin.get("/api/auth/totp/setup"));
        adminSecret = setup.get("secret").asString();
        assertThat(setup.get("otpauthUri").asString()).startsWith("otpauth://totp/");
        assertThat(admin.status(admin.send(HttpMethod.POST, "/api/auth/totp/setup", Map.of("code", "000000"))))
                .isEqualTo(401);
        String preAuthToken = admin.token;
        JsonNode me = admin.ok(admin.send(HttpMethod.POST, "/api/auth/totp/setup",
                Map.of("code", TOTP.codeAt(adminSecret, TOTP.currentStep()))));
        assertThat(me.get("stage").asString()).isEqualTo("AUTHENTICATED");
        assertThat(admin.token).isNotEqualTo(preAuthToken);
        assertThat(me.get("mustChangePassword").asBoolean()).isTrue();
        assertThat(admin.status(admin.get("/api/config"))).isEqualTo(403);
        assertThat(admin.status(admin.send(HttpMethod.POST, "/api/auth/password",
                Map.of("currentPassword", INITIAL, "newPassword", "short")))).isEqualTo(400);
        admin.ok(admin.send(HttpMethod.POST, "/api/auth/password",
                Map.of("currentPassword", INITIAL, "newPassword", CHANGED)));
        assertThat(admin.status(admin.get("/api/config"))).isEqualTo(200);
    }

    @Test
    @Order(4)
    void writesNeedCsrfTokenAndSameOrigin() {
        Map<String, Object> body = Map.of("config", Map.of("mode", "BLOCK"), "baseVersion", 0);
        String csrf = admin.csrf;
        admin.csrf = "wrong";
        assertThat(admin.status(admin.send(HttpMethod.PUT, "/api/config", body))).isEqualTo(403);
        admin.csrf = csrf;
        assertThat(client().put().uri("/api/config").cookie(COOKIE, admin.token).header("X-CSRF-Token", csrf)
                .header("Origin", "https://evil.example").contentType(MediaType.APPLICATION_JSON).bodyValue(body)
                .exchange().returnResult(byte[].class).getStatus().value()).isEqualTo(403);
        assertThat(client().put().uri("/api/config").cookie(COOKIE, admin.token).header("X-CSRF-Token", csrf)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED).bodyValue("config=x")
                .exchange().returnResult(byte[].class).getStatus().value()).isEqualTo(415);
    }

    @Test
    @Order(5)
    void publishesConfigToRedisWithVersionCheck() {
        JsonNode published = admin.ok(admin.send(HttpMethod.PUT, "/api/config", Map.of(
                "config", Map.of("mode", "BLOCK", "paranoiaLevel", 2,
                        "denyList", List.of(Map.of("cidr", "203.0.113.0/24", "note", "test"))),
                "baseVersion", 0, "comment", "first")));
        assertThat(published.get("version").asLong()).isEqualTo(1);
        assertThat(published.get("updatedBy").asString()).isEqualTo("admin");
        String inRedis = redis.opsForValue().get(LiveConfigCodec.KEY).block();
        assertThat(LiveConfigCodec.read(inRedis).paranoiaLevel()).isEqualTo(2);
        // Saving on top of an old version is refused.
        assertThat(admin.status(admin.send(HttpMethod.PUT, "/api/config",
                Map.of("config", Map.of("mode", "DETECT"), "baseVersion", 0)))).isEqualTo(409);
        // Invalid values are explained.
        assertThat(admin.json(admin.send(HttpMethod.PUT, "/api/config",
                        Map.of("config", Map.of("paranoiaLevel", 9), "baseVersion", 1))
                .exchange().expectStatus().isBadRequest().expectBody().returnResult())
                .get("error").asString()).contains("Paranoia");
        // Quick actions edit the current version.
        JsonNode after = admin.ok(admin.send(HttpMethod.POST, "/api/ip-lists/deny",
                Map.of("cidr", "198.51.100.7", "note", "from events page")));
        assertThat(after.get("version").asLong()).isEqualTo(2);
        assertThat(after.get("denyList").size()).isEqualTo(2);
        assertThat(after.get("mode").asString()).isEqualTo("BLOCK");
        JsonNode history = admin.ok(admin.get("/api/config/history"));
        assertThat(history.size()).isEqualTo(2);
        JsonNode rolledBack = admin.ok(admin.send(HttpMethod.POST, "/api/config/rollback/1", null));
        assertThat(rolledBack.get("version").asLong()).isEqualTo(3);
        assertThat(rolledBack.get("denyList").size()).isEqualTo(1);
    }

    @Test
    @Order(6)
    void rolesLimitWhatUsersCanDo() {
        admin.ok(admin.send(HttpMethod.POST, "/api/users",
                Map.of("username", "viewer1", "role", "VIEWER", "password", "Viewer-Passw0rd-789")));
        Browser viewer = new Browser();
        viewer.signIn("viewer1", "Viewer-Passw0rd-789", null);
        viewer.ok(viewer.send(HttpMethod.POST, "/api/auth/password",
                Map.of("currentPassword", "Viewer-Passw0rd-789", "newPassword", "Viewer-Changed-0000")));
        assertThat(viewer.status(viewer.get("/api/config"))).isEqualTo(200);
        assertThat(viewer.status(viewer.get("/api/rules"))).isEqualTo(200);
        assertThat(viewer.status(viewer.send(HttpMethod.PUT, "/api/config",
                Map.of("config", Map.of(), "baseVersion", 3)))).isEqualTo(403);
        assertThat(viewer.status(viewer.get("/api/users"))).isEqualTo(403);
        assertThat(viewer.status(viewer.get("/api/audit"))).isEqualTo(403);
        // Disabling the user signs them out at once.
        long id = admin.ok(admin.get("/api/users")).findValues("id").stream()
                .filter(n -> true).map(JsonNode::asLong).max(Long::compare).orElseThrow();
        admin.ok(admin.send(HttpMethod.PUT, "/api/users/" + id, Map.of("enabled", false)));
        assertThat(viewer.status(viewer.get("/api/config"))).isEqualTo(401);
    }

    @Test
    @Order(7)
    void totpCodesCannotBeReplayed() {
        Browser b = new Browser();
        b.login("admin", CHANGED);
        String code = TOTP.codeAt(adminSecret, TOTP.currentStep() + 1);
        b.ok(b.send(HttpMethod.POST, "/api/auth/totp", Map.of("code", code)));
        Browser c = new Browser();
        c.login("admin", CHANGED);
        assertThat(c.status(c.send(HttpMethod.POST, "/api/auth/totp", Map.of("code", code)))).isEqualTo(401);
    }

    @Test
    @Order(8)
    void ingestsGatewayEventsAndAnswersQueries() throws InterruptedException {
        String event = """
                {"timestamp":"%s","requestId":"req-1234567890","clientIp":"192.0.2.55","country":"GB","asn":64496,
                 "method":"GET","path":"/api/v1/supplements","host":"shop.example","userAgent":"curl/8",
                 "routeId":"protected-api","mode":"BLOCK","action":"BLOCKED","status":403,"anomalyScore":5,
                 "threshold":5,"matches":[{"ruleId":140100,"name":"SQL injection","category":"SQLI",
                 "severity":"CRITICAL","target":"ARGS:search","matched":"' OR 1=1"}]}"""
                .formatted(java.time.Instant.now().toString());
        redis.opsForStream().add("waf:events", Map.of("event", event)).block();
        eventually(() -> admin.ok(admin.get("/api/events?ip=192.0.2.55")).size() == 1);
        JsonNode found = admin.ok(admin.get("/api/events?ruleId=140100&category=SQLI"));
        assertThat(found.get(0).get("matches").get(0).get("target").asString()).isEqualTo("ARGS:search");
        JsonNode stats = admin.ok(admin.get("/api/stats?hours=1"));
        assertThat(stats.get("actions").get(0).get("key").asString()).isEqualTo("BLOCKED");
        assertThat(stats.get("ips").get(0).get("ip").asString()).isEqualTo("192.0.2.55");
        assertThat(admin.ok(admin.get("/api/stats/last-hour")).get("perMinute").size()).isEqualTo(60);
        // The block also produced a webhook summary.
        eventually(() -> WEBHOOK_POSTS.stream().anyMatch(p -> p.contains("1 security events (1 blocked)")
                && p.contains("192.0.2.55 (GB): 1") && p.contains("140100 SQL injection") && p.contains("https://waf.example/events")));
    }

    @Test
    @Order(9)
    void bansCanBeListedAddedAndLifted() {
        admin.ok(admin.send(HttpMethod.POST, "/api/bans", Map.of("subject", "192.0.2.99", "seconds", 600, "reason", "test")));
        JsonNode bans = admin.ok(admin.get("/api/bans"));
        assertThat(bans.findValuesAsString("subject")).contains("192.0.2.99");
        assertThat(redis.hasKey(LiveConfigCodec.BAN_PREFIX + "192.0.2.99").block()).isTrue();
        admin.ok(admin.send(HttpMethod.DELETE, "/api/bans?subject=192.0.2.99", null));
        assertThat(redis.hasKey(LiveConfigCodec.BAN_PREFIX + "192.0.2.99").block()).isFalse();
    }

    @Test
    @Order(10)
    void testerAndRuleCatalogue() {
        JsonNode result = admin.ok(admin.send(HttpMethod.POST, "/api/tester",
                Map.of("method", "GET", "path", "/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--")));
        assertThat(result.get("attack").asBoolean()).isTrue();
        JsonNode benign = admin.ok(admin.send(HttpMethod.POST, "/api/tester",
                Map.of("method", "POST", "path", "/reviews", "headers", Map.of("Content-Type", "application/json"),
                        "body", "{\"review\":\"Great product\"}")));
        assertThat(benign.get("attack").asBoolean()).isFalse();
        assertThat(admin.ok(admin.get("/api/rules")).size()).isGreaterThan(100);
        JsonNode invalid = admin.ok(admin.send(HttpMethod.POST, "/api/rules/validate",
                Map.of("yaml", "rules:\n  - id: 140100\n    name: dup\n    category: SQLI\n    severity: CRITICAL\n"
                        + "    targets: [ARGS]\n    regex: 'x'\n")));
        assertThat(invalid.get("valid").asBoolean()).isFalse();
    }

    @Test
    @Order(11)
    void auditLogRecordsActions() {
        JsonNode audit = admin.ok(admin.get("/api/audit"));
        assertThat(audit.findValuesAsString("action")).contains("LOGIN", "CONFIG_PUBLISHED", "TOTP_ENROLLED",
                "LOGIN_FAILED", "BAN_ADDED", "USER_CREATED");
    }

    @Test
    @Order(12)
    void repeatedFailuresLockTheAccount() {
        admin.ok(admin.send(HttpMethod.POST, "/api/users",
                Map.of("username", "locktest", "role", "VIEWER", "password", "Lock-Test-Passw0rd")));
        for (int i = 0; i < 5; i++) {
            client().post().uri("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(Map.of("username", "locktest", "password", "nope-nope-nope")).exchange()
                    .expectStatus().isUnauthorized();
        }
        client().post().uri("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("username", "locktest", "password", "Lock-Test-Passw0rd")).exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    @Order(13)
    void logoutEndsTheSession() {
        admin.ok(admin.send(HttpMethod.POST, "/api/auth/logout", null));
        assertThat(admin.status(admin.get("/api/config"))).isEqualTo(401);
    }

    private static void eventually(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(250);
        }
        assertThat(condition.getAsBoolean()).isTrue();
    }
}
