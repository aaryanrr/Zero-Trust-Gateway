package com.waf.zerotrustgateway.admin.security;

import com.waf.zerotrustgateway.admin.config.AdminProperties;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

/** Redis-backed sessions with idle and absolute timeouts, revocable per user. */
public final class SessionStore {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Duration PRE_AUTH_TTL = Duration.ofMinutes(5);

    private final ReactiveStringRedisTemplate redis;
    private final AdminProperties properties;
    private final JsonMapper json = JsonMapper.shared();

    public SessionStore(ReactiveStringRedisTemplate redis, AdminProperties properties) {
        this.redis = redis;
        this.properties = properties;
    }

    public static String randomToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Stores the session under a fresh token and returns the token. */
    public Mono<String> create(AdminSession session) {
        String token = randomToken();
        return save(token, session).thenReturn(token);
    }

    public Mono<Void> save(String token, AdminSession session) {
        Duration ttl = ttl(session);
        if (ttl.isNegative() || ttl.isZero()) {
            return delete(token);
        }
        String key = key(token);
        String index = userIndex(session.userId());
        return redis.opsForValue().set(key, json.writeValueAsString(session), ttl)
                .then(redis.opsForSet().add(index, hash(token)))
                .then(redis.expire(index, properties.sessionMaxAge().plusHours(1)))
                .then();
    }

    /** The session for a token, if it exists and has not passed its absolute lifetime. */
    public Mono<AdminSession> find(String token) {
        if (token == null || token.length() < 20 || token.length() > 100) {
            return Mono.empty();
        }
        return redis.opsForValue().get(key(token))
                .map(text -> json.readValue(text, AdminSession.class))
                .filter(s -> System.currentTimeMillis() - s.createdAtMillis() < properties.sessionMaxAge().toMillis());
    }

    /** Extends the idle timeout (at most once a minute, to save writes). */
    public Mono<Void> touch(String token, AdminSession session) {
        long now = System.currentTimeMillis();
        if (now - session.lastSeenMillis() < 60_000) {
            return Mono.empty();
        }
        return save(token, session.withLastSeen(now));
    }

    public Mono<Void> delete(String token) {
        return redis.delete(key(token)).then();
    }

    /** Signs the user out everywhere (password change, role change, account disabled). */
    public Mono<Void> deleteAllForUser(long userId) {
        String index = userIndex(userId);
        return redis.opsForSet().members(index)
                .flatMap(h -> redis.delete("waf:admin:session:" + h))
                .then(redis.delete(index))
                .then();
    }

    private Duration ttl(AdminSession session) {
        if (session.stage() != AdminSession.Stage.AUTHENTICATED) {
            return PRE_AUTH_TTL;
        }
        long remaining = session.createdAtMillis() + properties.sessionMaxAge().toMillis() - System.currentTimeMillis();
        return Duration.ofMillis(Math.min(remaining, properties.sessionIdleTimeout().toMillis()));
    }

    private static String key(String token) {
        return "waf:admin:session:" + hash(token);
    }

    private static String userIndex(long userId) {
        return "waf:admin:user-sessions:" + userId;
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
