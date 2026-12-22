package com.waf.zerotrustgateway.admin.user;

import com.waf.zerotrustgateway.admin.security.Role;
import io.r2dbc.spi.Readable;
import java.time.Instant;
import java.time.OffsetDateTime;
import org.jspecify.annotations.Nullable;
import org.springframework.r2dbc.core.DatabaseClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

public final class UserRepository {

    private static final String COLUMNS = "id, username, password_hash, role, totp_secret, totp_last_step, enabled, "
            + "must_change_password, failed_attempts, locked_until, created_at, last_login_at";

    private final DatabaseClient db;

    public UserRepository(DatabaseClient db) {
        this.db = db;
    }

    public Mono<AdminUser> findByUsername(String username) {
        return db.sql("SELECT " + COLUMNS + " FROM admin_user WHERE username = :u").bind("u", username)
                .map(UserRepository::map).one();
    }

    public Mono<AdminUser> findById(long id) {
        return db.sql("SELECT " + COLUMNS + " FROM admin_user WHERE id = :id").bind("id", id)
                .map(UserRepository::map).one();
    }

    public Flux<AdminUser> findAll() {
        return db.sql("SELECT " + COLUMNS + " FROM admin_user ORDER BY username").map(UserRepository::map).all();
    }

    public Mono<Long> count() {
        return db.sql("SELECT count(*) AS n FROM admin_user").map(r -> r.get("n", Long.class)).one();
    }

    public Mono<Long> countEnabledAdmins() {
        return db.sql("SELECT count(*) AS n FROM admin_user WHERE role = 'ADMIN' AND enabled")
                .map(r -> r.get("n", Long.class)).one();
    }

    public Mono<AdminUser> insert(String username, String passwordHash, Role role, boolean mustChangePassword) {
        return db.sql("INSERT INTO admin_user (username, password_hash, role, must_change_password) "
                        + "VALUES (:u, :p, :r, :m) RETURNING " + COLUMNS)
                .bind("u", username).bind("p", passwordHash).bind("r", role.name()).bind("m", mustChangePassword)
                .map(UserRepository::map).one();
    }

    public Mono<Void> recordFailure(long id, int maxAttempts, java.time.Duration lockFor) {
        // Right-hand sides see the old row, so both CASEs test the same count.
        return db.sql("UPDATE admin_user SET "
                        + "locked_until = CASE WHEN failed_attempts + 1 >= :max "
                        + "THEN now() + make_interval(secs => :secs) ELSE locked_until END, "
                        + "failed_attempts = CASE WHEN failed_attempts + 1 >= :max THEN 0 ELSE failed_attempts + 1 END "
                        + "WHERE id = :id")
                .bind("max", maxAttempts).bind("secs", (double) lockFor.toSeconds()).bind("id", id)
                .then();
    }

    public Mono<Void> recordLogin(long id) {
        return db.sql("UPDATE admin_user SET failed_attempts = 0, locked_until = NULL, last_login_at = now() WHERE id = :id")
                .bind("id", id).then();
    }

    public Mono<Void> setTotp(long id, @Nullable String encryptedSecret, long lastStep) {
        var spec = db.sql("UPDATE admin_user SET totp_secret = :s, totp_last_step = :step WHERE id = :id")
                .bind("step", lastStep).bind("id", id);
        spec = encryptedSecret == null ? spec.bindNull("s", String.class) : spec.bind("s", encryptedSecret);
        return spec.then();
    }

    /** Records the step of an accepted code; false if a code for this or a later step was already used. */
    public Mono<Boolean> useTotpStep(long id, long step) {
        return db.sql("UPDATE admin_user SET totp_last_step = :step WHERE id = :id AND totp_last_step < :step")
                .bind("step", step).bind("id", id).fetch().rowsUpdated().map(n -> n > 0);
    }

    public Mono<Void> setPassword(long id, String hash, boolean mustChange) {
        return db.sql("UPDATE admin_user SET password_hash = :p, must_change_password = :m WHERE id = :id")
                .bind("p", hash).bind("m", mustChange).bind("id", id).then();
    }

    public Mono<Void> update(long id, Role role, boolean enabled) {
        return db.sql("UPDATE admin_user SET role = :r, enabled = :e WHERE id = :id")
                .bind("r", role.name()).bind("e", enabled).bind("id", id).then();
    }

    public Mono<Void> delete(long id) {
        return db.sql("DELETE FROM admin_user WHERE id = :id").bind("id", id).then();
    }

    private static AdminUser map(Readable row) {
        return new AdminUser(
                row.get("id", Long.class),
                row.get("username", String.class),
                row.get("password_hash", String.class),
                Role.valueOf(row.get("role", String.class)),
                row.get("totp_secret", String.class),
                row.get("totp_last_step", Long.class),
                Boolean.TRUE.equals(row.get("enabled", Boolean.class)),
                Boolean.TRUE.equals(row.get("must_change_password", Boolean.class)),
                row.get("failed_attempts", Integer.class),
                instant(row.get("locked_until", OffsetDateTime.class)),
                instant(row.get("created_at", OffsetDateTime.class)),
                instant(row.get("last_login_at", OffsetDateTime.class)));
    }

    static @Nullable Instant instant(@Nullable OffsetDateTime time) {
        return time == null ? null : time.toInstant();
    }
}
