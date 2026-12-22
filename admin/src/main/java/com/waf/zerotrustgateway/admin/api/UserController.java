package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.audit.AuditService;
import com.waf.zerotrustgateway.admin.security.AdminSession;
import com.waf.zerotrustgateway.admin.security.ClientIp;
import com.waf.zerotrustgateway.admin.security.PasswordHasher;
import com.waf.zerotrustgateway.admin.security.Role;
import com.waf.zerotrustgateway.admin.security.SessionStore;
import com.waf.zerotrustgateway.admin.user.AdminUser;
import com.waf.zerotrustgateway.admin.user.UserRepository;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/** User management (ADMIN only). New and reset accounts must change their password and enrol TOTP. */
@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserRepository users;
    private final PasswordHasher hasher;
    private final SessionStore sessions;
    private final AuditService audit;
    private final ClientIp clientIp;

    public UserController(UserRepository users, PasswordHasher hasher, SessionStore sessions, AuditService audit,
            ClientIp clientIp) {
        this.users = users;
        this.hasher = hasher;
        this.sessions = sessions;
        this.audit = audit;
        this.clientIp = clientIp;
    }

    public record UserView(long id, String username, String role, boolean enabled, boolean totpEnrolled,
            boolean mustChangePassword, String createdAt, @Nullable String lastLoginAt, boolean locked) {

        static UserView of(AdminUser u) {
            return new UserView(u.id(), u.username(), u.role().name(), u.enabled(), u.totpEnrolled(),
                    u.mustChangePassword(), u.createdAt().toString(),
                    u.lastLoginAt() == null ? null : u.lastLoginAt().toString(),
                    u.lockedUntil() != null && u.lockedUntil().isAfter(java.time.Instant.now()));
        }
    }

    public record CreateUser(@Nullable String username, @Nullable String role, @Nullable String password) {
    }

    public record UpdateUser(@Nullable String role, @Nullable Boolean enabled) {
    }

    public record ResetPassword(@Nullable String password) {
    }

    @GetMapping
    public Mono<List<UserView>> list(ServerWebExchange exchange) {
        Auth.require(exchange, Role.ADMIN);
        return users.findAll().map(UserView::of).collectList();
    }

    @PostMapping
    public Mono<UserView> create(@RequestBody CreateUser body, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.ADMIN);
        String username = body.username() == null ? "" : body.username().strip();
        if (!username.matches("[A-Za-z0-9._@-]{3,64}")) {
            return Mono.error(ApiException.badRequest("Username must be 3-64 of letters, digits and . _ @ -"));
        }
        Role role = role(body.role());
        String violation = PasswordHasher.policyViolation(body.password(), username);
        if (violation != null) {
            return Mono.error(ApiException.badRequest(violation));
        }
        return Mono.fromCallable(() -> hasher.hash(body.password())).subscribeOn(Schedulers.boundedElastic())
                .flatMap(hash -> users.insert(username, hash, role, true))
                .onErrorMap(DataIntegrityViolationException.class, e -> ApiException.badRequest("Username already exists"))
                .flatMap(u -> audit.record(me.username(), clientIp.of(exchange), "USER_CREATED", username,
                        Map.of("role", role.name())).thenReturn(UserView.of(u)));
    }

    @PutMapping("/{id}")
    public Mono<UserView> update(@PathVariable long id, @RequestBody UpdateUser body, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.ADMIN);
        return users.findById(id).switchIfEmpty(Mono.error(ApiException.notFound("No such user")))
                .flatMap(user -> {
                    Role role = body.role() == null ? user.role() : role(body.role());
                    boolean enabled = body.enabled() == null ? user.enabled() : body.enabled();
                    if (user.id() == me.userId() && (role != Role.ADMIN || !enabled)) {
                        return Mono.error(ApiException.badRequest("You cannot demote or disable yourself"));
                    }
                    return guardLastAdmin(user, role, enabled)
                            .then(users.update(id, role, enabled))
                            .then(sessions.deleteAllForUser(id))
                            .then(audit.record(me.username(), clientIp.of(exchange), "USER_UPDATED", user.username(),
                                    Map.of("role", role.name(), "enabled", enabled)))
                            .then(users.findById(id)).map(UserView::of);
                });
    }

    @PostMapping("/{id}/reset-password")
    public Mono<Map<String, Boolean>> resetPassword(@PathVariable long id, @RequestBody ResetPassword body,
            ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.ADMIN);
        return users.findById(id).switchIfEmpty(Mono.error(ApiException.notFound("No such user")))
                .flatMap(user -> {
                    String violation = PasswordHasher.policyViolation(body.password(), user.username());
                    if (violation != null) {
                        return Mono.error(ApiException.badRequest(violation));
                    }
                    return Mono.fromCallable(() -> hasher.hash(body.password())).subscribeOn(Schedulers.boundedElastic())
                            .flatMap(hash -> users.setPassword(id, hash, true))
                            .then(sessions.deleteAllForUser(id))
                            .then(audit.record(me.username(), clientIp.of(exchange), "USER_PASSWORD_RESET",
                                    user.username(), null))
                            .thenReturn(Map.of("ok", true));
                });
    }

    @PostMapping("/{id}/reset-totp")
    public Mono<Map<String, Boolean>> resetTotp(@PathVariable long id, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.ADMIN);
        return users.findById(id).switchIfEmpty(Mono.error(ApiException.notFound("No such user")))
                .flatMap(user -> users.setTotp(id, null, 0)
                        .then(sessions.deleteAllForUser(id))
                        .then(audit.record(me.username(), clientIp.of(exchange), "USER_TOTP_RESET", user.username(), null))
                        .thenReturn(Map.of("ok", true)));
    }

    @DeleteMapping("/{id}")
    public Mono<Map<String, Boolean>> delete(@PathVariable long id, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.ADMIN);
        if (id == me.userId()) {
            return Mono.error(ApiException.badRequest("You cannot delete yourself"));
        }
        return users.findById(id).switchIfEmpty(Mono.error(ApiException.notFound("No such user")))
                .flatMap(user -> guardLastAdmin(user, Role.VIEWER, false)
                        .then(users.delete(id))
                        .then(sessions.deleteAllForUser(id))
                        .then(audit.record(me.username(), clientIp.of(exchange), "USER_DELETED", user.username(), null))
                        .thenReturn(Map.of("ok", true)));
    }

    private Mono<Void> guardLastAdmin(AdminUser user, Role newRole, boolean newEnabled) {
        if (user.role() != Role.ADMIN || !user.enabled() || (newRole == Role.ADMIN && newEnabled)) {
            return Mono.empty();
        }
        return users.countEnabledAdmins().flatMap(n -> n <= 1
                ? Mono.error(ApiException.badRequest("At least one enabled admin must remain"))
                : Mono.empty());
    }

    private static Role role(@Nullable String value) {
        try {
            return Role.valueOf(value == null ? "VIEWER" : value.strip().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("Role must be ADMIN, OPERATOR or VIEWER");
        }
    }
}
