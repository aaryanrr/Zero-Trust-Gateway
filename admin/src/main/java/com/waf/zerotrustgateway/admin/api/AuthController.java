package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.audit.AuditService;
import com.waf.zerotrustgateway.admin.config.AdminProperties;
import com.waf.zerotrustgateway.admin.security.AdminSession;
import com.waf.zerotrustgateway.admin.security.AuthWebFilter;
import com.waf.zerotrustgateway.admin.security.ClientIp;
import com.waf.zerotrustgateway.admin.security.PasswordHasher;
import com.waf.zerotrustgateway.admin.security.SecretBox;
import com.waf.zerotrustgateway.admin.security.SessionStore;
import com.waf.zerotrustgateway.admin.security.Totp;
import com.waf.zerotrustgateway.admin.user.AdminUser;
import com.waf.zerotrustgateway.admin.user.UserRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Two-step sign-in. {@code POST /login} checks the password; then either {@code POST /totp}
 * (enrolled users) or {@code GET}+{@code POST /totp/setup} (first sign-in) completes it. TOTP is
 * mandatory for every account. Each step issues a new session token.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final String INVALID = "Invalid username or password";
    private static final int MAX_FAILURES = 5;
    private static final Duration LOCK_FOR = Duration.ofMinutes(15);
    private static final int MAX_LOGINS_PER_IP = 30;

    private final UserRepository users;
    private final PasswordHasher hasher;
    private final SessionStore sessions;
    private final AuthWebFilter authFilter;
    private final Totp totp;
    private final SecretBox secrets;
    private final AuditService audit;
    private final ClientIp clientIp;
    private final ReactiveStringRedisTemplate redis;
    private final AdminProperties properties;

    public AuthController(UserRepository users, PasswordHasher hasher, SessionStore sessions, AuthWebFilter authFilter,
            Totp totp, SecretBox secrets, AuditService audit, ClientIp clientIp, ReactiveStringRedisTemplate redis,
            AdminProperties properties) {
        this.users = users;
        this.hasher = hasher;
        this.sessions = sessions;
        this.authFilter = authFilter;
        this.totp = totp;
        this.secrets = secrets;
        this.audit = audit;
        this.clientIp = clientIp;
        this.redis = redis;
        this.properties = properties;
    }

    public record LoginRequest(@Nullable String username, @Nullable String password) {
    }

    public record CodeRequest(@Nullable String code) {
    }

    public record PasswordRequest(@Nullable String currentPassword, @Nullable String newPassword) {
    }

    @PostMapping("/login")
    public Mono<Map<String, Object>> login(@RequestBody LoginRequest body, ServerWebExchange exchange) {
        String ip = clientIp.of(exchange);
        String username = body.username() == null ? "" : body.username().strip();
        String password = body.password() == null ? "" : body.password();
        if (username.isEmpty() || username.length() > 64 || password.length() > PasswordHasher.MAX_LENGTH) {
            return Mono.error(new ApiException(HttpStatus.UNAUTHORIZED, INVALID));
        }
        String throttleKey = "waf:admin:login-ip:" + ip;
        return redis.opsForValue().increment(throttleKey)
                .flatMap(n -> redis.expire(throttleKey, Duration.ofMinutes(15)).thenReturn(n))
                .flatMap(n -> {
                    if (n > MAX_LOGINS_PER_IP) {
                        return audit.record(username, ip, "LOGIN_THROTTLED", null, null)
                                .then(Mono.error(new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                                        "Too many sign-in attempts, try again later")));
                    }
                    return users.findByUsername(username)
                            .map(java.util.Optional::of).defaultIfEmpty(java.util.Optional.empty())
                            .flatMap(found -> checkPassword(found.orElse(null), password)
                                    .flatMap(ok -> found.isEmpty() || !ok
                                            ? fail(found.orElse(null), username, ip, "LOGIN_FAILED")
                                            : startSession(found.get(), ip, exchange)));
                });
    }

    private Mono<Boolean> checkPassword(@Nullable AdminUser user, String password) {
        return Mono.fromCallable(() -> {
            if (user == null) {
                hasher.burnTime(password);
                return false;
            }
            boolean matches = hasher.matches(password, user.passwordHash());
            boolean locked = user.lockedUntil() != null && user.lockedUntil().isAfter(Instant.now());
            return matches && user.enabled() && !locked;
        }).subscribeOn(Schedulers.boundedElastic());
    }

    private <T> Mono<T> fail(@Nullable AdminUser user, String username, String ip, String action) {
        Mono<Void> count = user == null ? Mono.empty() : users.recordFailure(user.id(), MAX_FAILURES, LOCK_FOR);
        return count.then(audit.record(username, ip, action, null, null))
                .then(Mono.error(new ApiException(HttpStatus.UNAUTHORIZED,
                        action.equals("LOGIN_FAILED") ? INVALID : "Invalid code")));
    }

    private Mono<Map<String, Object>> startSession(AdminUser user, String ip, ServerWebExchange exchange) {
        long now = System.currentTimeMillis();
        AdminSession session = new AdminSession(user.id(), user.username(), user.role(), AdminSession.Stage.PASSWORD_OK,
                SessionStore.randomToken(), now, now, null, user.mustChangePassword(), ip);
        return sessions.create(session).flatMap(token -> {
            setCookie(exchange, token);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("next", user.totpEnrolled() ? "TOTP" : "TOTP_SETUP");
            result.put("csrfToken", session.csrfToken());
            return audit.record(user.username(), ip, "LOGIN_PASSWORD_OK", null, null).thenReturn(result);
        });
    }

    @GetMapping("/totp/setup")
    public Mono<Map<String, String>> totpSetup(ServerWebExchange exchange) {
        AdminSession session = Auth.session(exchange);
        String token = exchange.getAttribute(AuthWebFilter.TOKEN_ATTR);
        return users.findById(session.userId()).flatMap(user -> {
            if (session.stage() != AdminSession.Stage.PASSWORD_OK || user.totpEnrolled()) {
                return Mono.error(ApiException.badRequest("Two-factor authentication is already set up"));
            }
            String secret = Totp.newSecret();
            return sessions.save(token, session.withPendingTotp(secrets.encrypt(secret)))
                    .thenReturn(Map.of("secret", secret,
                            "otpauthUri", Totp.otpauthUri("Zero Trust Gateway", user.username(), secret)));
        });
    }

    @PostMapping("/totp/setup")
    public Mono<Map<String, Object>> totpSetupConfirm(@RequestBody CodeRequest body, ServerWebExchange exchange) {
        AdminSession session = Auth.session(exchange);
        String ip = clientIp.of(exchange);
        if (session.stage() != AdminSession.Stage.PASSWORD_OK || session.pendingTotpSecret() == null) {
            return Mono.error(ApiException.badRequest("Start two-factor setup first"));
        }
        String secret = secrets.decrypt(session.pendingTotpSecret());
        long step = totp.verify(secret, body.code(), 0);
        return users.findById(session.userId()).flatMap(user -> {
            if (user.totpEnrolled()) {
                return Mono.error(ApiException.badRequest("Two-factor authentication is already set up"));
            }
            if (step < 0) {
                return fail(user, user.username(), ip, "TOTP_SETUP_FAILED");
            }
            return users.setTotp(user.id(), secrets.encrypt(secret), step)
                    .then(audit.record(user.username(), ip, "TOTP_ENROLLED", null, null))
                    .then(complete(user, session, exchange, ip));
        });
    }

    @PostMapping("/totp")
    public Mono<Map<String, Object>> totpVerify(@RequestBody CodeRequest body, ServerWebExchange exchange) {
        AdminSession session = Auth.session(exchange);
        String ip = clientIp.of(exchange);
        if (session.stage() != AdminSession.Stage.PASSWORD_OK) {
            return Mono.error(ApiException.badRequest("Already signed in"));
        }
        return users.findById(session.userId()).flatMap(user -> {
            if (!user.totpEnrolled() || !user.enabled()) {
                return Mono.error(ApiException.badRequest("Two-factor authentication is not set up"));
            }
            long step = totp.verify(secrets.decrypt(user.totpSecret()), body.code(), user.totpLastStep());
            if (step < 0) {
                return fail(user, user.username(), ip, "TOTP_FAILED");
            }
            // Atomic: of two requests racing with the same code, only one wins.
            return users.useTotpStep(user.id(), step).flatMap(fresh -> fresh
                    ? complete(user, session, exchange, ip)
                    : fail(user, user.username(), ip, "TOTP_REPLAYED"));
        });
    }

    /** Replaces the pre-auth session with an authenticated one under a new token. */
    private Mono<Map<String, Object>> complete(AdminUser user, AdminSession session, ServerWebExchange exchange,
            String ip) {
        String oldToken = exchange.getAttribute(AuthWebFilter.TOKEN_ATTR);
        long now = System.currentTimeMillis();
        AdminSession authenticated = new AdminSession(user.id(), user.username(), user.role(),
                AdminSession.Stage.AUTHENTICATED, SessionStore.randomToken(), now, now, null, user.mustChangePassword(), ip);
        return sessions.delete(oldToken)
                .then(sessions.create(authenticated))
                .flatMap(token -> {
                    setCookie(exchange, token);
                    return users.recordLogin(user.id())
                            .then(audit.record(user.username(), ip, "LOGIN", null, null))
                            .thenReturn(me(authenticated));
                });
    }

    @GetMapping("/me")
    public Map<String, Object> me(ServerWebExchange exchange) {
        return me(Auth.session(exchange));
    }

    private static Map<String, Object> me(AdminSession session) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("username", session.username());
        result.put("role", session.role().name());
        result.put("stage", session.stage().name());
        result.put("csrfToken", session.csrfToken());
        result.put("mustChangePassword", session.mustChangePassword());
        return result;
    }

    @PostMapping("/password")
    public Mono<Map<String, Object>> changePassword(@RequestBody PasswordRequest body, ServerWebExchange exchange) {
        AdminSession session = Auth.require(exchange, com.waf.zerotrustgateway.admin.security.Role.VIEWER);
        String ip = clientIp.of(exchange);
        String current = body.currentPassword() == null ? "" : body.currentPassword();
        String next = body.newPassword() == null ? "" : body.newPassword();
        String violation = PasswordHasher.policyViolation(next, session.username());
        if (violation != null) {
            return Mono.error(ApiException.badRequest(violation));
        }
        if (next.equals(current)) {
            return Mono.error(ApiException.badRequest("The new password must differ from the current one"));
        }
        return users.findById(session.userId())
                .flatMap(user -> checkPassword(user, current).flatMap(ok -> ok
                        ? Mono.fromCallable(() -> hasher.hash(next)).subscribeOn(Schedulers.boundedElastic())
                                .flatMap(hash -> users.setPassword(user.id(), hash, false))
                                .then(sessions.deleteAllForUser(user.id()))
                                .then(audit.record(user.username(), ip, "PASSWORD_CHANGED", null, null))
                                .then(Mono.defer(() -> {
                                    long now = System.currentTimeMillis();
                                    AdminSession fresh = new AdminSession(user.id(), user.username(), user.role(),
                                            AdminSession.Stage.AUTHENTICATED, SessionStore.randomToken(), now, now, null,
                                            false, ip);
                                    return sessions.create(fresh).map(token -> {
                                        setCookie(exchange, token);
                                        return me(fresh);
                                    });
                                }))
                        : Mono.error(ApiException.badRequest("Current password is wrong"))));
    }

    @PostMapping("/logout")
    public Mono<Map<String, Boolean>> logout(ServerWebExchange exchange) {
        String token = exchange.getAttribute(AuthWebFilter.TOKEN_ATTR);
        AdminSession session = Auth.session(exchange);
        exchange.getResponse().addCookie(ResponseCookie.from(authFilter.cookieName(), "")
                .httpOnly(true).secure(properties.cookieSecure()).sameSite("Strict").path("/").maxAge(0).build());
        return sessions.delete(token)
                .then(audit.record(session.username(), clientIp.of(exchange), "LOGOUT", null, null))
                .thenReturn(Map.of("ok", true));
    }

    private void setCookie(ServerWebExchange exchange, String token) {
        exchange.getResponse().addCookie(ResponseCookie.from(authFilter.cookieName(), token)
                .httpOnly(true)
                .secure(properties.cookieSecure())
                .sameSite("Strict")
                .path("/")
                .maxAge(properties.sessionMaxAge())
                .build());
    }
}
