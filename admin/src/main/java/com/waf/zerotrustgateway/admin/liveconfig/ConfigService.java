package com.waf.zerotrustgateway.admin.liveconfig;

import com.waf.zerotrustgateway.admin.api.ApiException;
import com.waf.zerotrustgateway.core.config.LiveConfig;
import com.waf.zerotrustgateway.core.config.LiveConfigCodec;
import io.r2dbc.postgresql.codec.Json;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.function.UnaryOperator;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.r2dbc.core.DatabaseClient;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.util.retry.Retry;

/**
 * The live config's source of truth is PostgreSQL (every version is kept); Redis carries the
 * current one to the gateways. Publishing is optimistic: the caller names the version it edited,
 * and a concurrent change makes the second save fail with 409 instead of silently losing the first.
 */
public final class ConfigService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(ConfigService.class);

    private final DatabaseClient db;
    private final ReactiveStringRedisTemplate redis;
    private @Nullable Disposable sync;

    public ConfigService(DatabaseClient db, ReactiveStringRedisTemplate redis) {
        this.db = db;
        this.redis = redis;
    }

    public record Version(long version, String createdAt, @Nullable String createdBy, @Nullable String comment) {
    }

    public Mono<LiveConfig> current() {
        return db.sql("SELECT config FROM live_config_version ORDER BY version DESC LIMIT 1")
                .map(row -> LiveConfigCodec.read(row.get("config", Json.class).asString()))
                .one()
                .defaultIfEmpty(LiveConfig.empty());
    }

    public Mono<LiveConfig> version(long version) {
        return db.sql("SELECT config FROM live_config_version WHERE version = :v").bind("v", version)
                .map(row -> LiveConfigCodec.read(row.get("config", Json.class).asString()))
                .one()
                .switchIfEmpty(Mono.error(ApiException.notFound("No config version " + version)));
    }

    public Mono<List<Version>> history(int limit) {
        return db.sql("SELECT version, created_at, created_by, comment FROM live_config_version "
                        + "ORDER BY version DESC LIMIT :l").bind("l", limit)
                .map(row -> new Version(row.get("version", Long.class),
                        row.get("created_at", OffsetDateTime.class).toInstant().toString(),
                        row.get("created_by", String.class), row.get("comment", String.class)))
                .all().collectList();
    }

    /**
     * Validates and publishes {@code config} as version {@code baseVersion + 1}.
     *
     * @throws ApiException 409 if someone else published since {@code baseVersion}
     */
    public Mono<LiveConfig> publish(LiveConfig config, long baseVersion, String user, @Nullable String comment) {
        try {
            ConfigValidator.validate(config);
        } catch (IllegalArgumentException e) {
            return Mono.error(ApiException.badRequest(e.getMessage()));
        }
        long next = baseVersion + 1;
        LiveConfig stamped = new LiveConfig(next, Instant.now().toString(), user, config.mode(), config.paranoiaLevel(),
                config.anomalyThreshold(), config.maxBodyBytes(), config.routes(), config.exclusions(),
                config.disabledRuleIds(), config.customRules(), config.rateLimits(), config.autoBan(),
                config.allowList(), config.denyList(), config.geo(), config.reputation(), config.bot(),
                config.response());
        String json = LiveConfigCodec.write(stamped);
        return current().flatMap(cur -> {
            if (cur.version() != baseVersion) {
                return Mono.error(new ApiException(HttpStatus.CONFLICT,
                        "The config was changed by " + cur.updatedBy() + " (version " + cur.version()
                                + "). Reload and apply your change again."));
            }
            var spec = db.sql("INSERT INTO live_config_version (version, config, created_by, comment) "
                            + "VALUES (:v, :c, :u, :m)")
                    .bind("v", next).bind("c", Json.of(json)).bind("u", user);
            spec = comment == null ? spec.bindNull("m", String.class) : spec.bind("m", comment);
            return spec.then()
                    .onErrorMap(DataIntegrityViolationException.class, e -> new ApiException(HttpStatus.CONFLICT,
                            "The config was changed at the same time. Reload and apply your change again."))
                    .then(push(json, next))
                    .thenReturn(stamped);
        });
    }

    /** Read-modify-write with a few retries on conflict, for one-click actions like "block this IP". */
    public Mono<LiveConfig> update(UnaryOperator<LiveConfig> change, String user, String comment) {
        return Mono.defer(() -> current().flatMap(cur -> publish(change.apply(cur), cur.version(), user, comment)))
                .retryWhen(Retry.max(3).filter(e -> e instanceof ApiException a && a.status() == HttpStatus.CONFLICT));
    }

    private Mono<Void> push(String json, long version) {
        return redis.opsForValue().set(LiveConfigCodec.KEY, json)
                .then(redis.convertAndSend(LiveConfigCodec.CHANNEL, Long.toString(version)))
                .doOnSuccess(n -> log.info("Published live config version {} to {} subscriber(s)", version, n))
                .onErrorResume(e -> {
                    // Saved in the database; the sync loop pushes it when Redis is back.
                    log.warn("Config version {} saved but not yet pushed to Redis: {}", version, e.toString());
                    return Mono.empty();
                })
                .then();
    }

    /** Keeps Redis in step with the database (after a Redis restart or a failed push). */
    public void startSync() {
        sync = Flux.interval(Duration.ZERO, Duration.ofSeconds(30))
                .onBackpressureDrop()
                .concatMap(tick -> current()
                        .filter(c -> c.version() > 0)
                        .flatMap(c -> redis.opsForValue().get(LiveConfigCodec.KEY)
                                .map(LiveConfigCodec::read)
                                .map(LiveConfig::version)
                                .defaultIfEmpty(-1L)
                                .filter(v -> v != c.version())
                                .flatMap(v -> push(LiveConfigCodec.write(c), c.version())))
                        .onErrorResume(e -> Mono.empty()))
                .subscribe();
    }

    @Override
    public void close() {
        if (sync != null) {
            sync.dispose();
        }
    }
}
