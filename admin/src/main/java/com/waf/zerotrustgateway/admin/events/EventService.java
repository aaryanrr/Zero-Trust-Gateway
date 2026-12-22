package com.waf.zerotrustgateway.admin.events;

import com.waf.zerotrustgateway.core.event.SecurityEvent;
import io.r2dbc.postgresql.codec.Json;
import io.r2dbc.spi.Readable;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Range;
import org.springframework.data.redis.connection.stream.Consumer;
import org.springframework.data.redis.connection.stream.MapRecord;
import org.springframework.data.redis.connection.stream.ReadOffset;
import org.springframework.data.redis.connection.stream.RecordId;
import org.springframework.data.redis.connection.stream.StreamOffset;
import org.springframework.data.redis.connection.stream.StreamReadOptions;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.r2dbc.core.DatabaseClient;
import reactor.core.Disposable;
import reactor.core.Disposables;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Copies security events from the gateways' Redis stream into PostgreSQL (a consumer group, so
 * nothing is lost across restarts and several admin instances share the work), answers queries
 * for the events page and the dashboard, and deletes old events.
 */
public final class EventService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(EventService.class);
    private static final String GROUP = "admin";
    private static final JsonMapper JSON = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();

    private final DatabaseClient db;
    private final ReactiveStringRedisTemplate redis;
    private final String stream;
    private final int retentionDays;
    private final String consumer = "admin-" + java.util.UUID.randomUUID().toString().substring(0, 8);
    private final Disposable.Composite tasks = Disposables.composite();
    private final java.util.function.Consumer<SecurityEvent> onEvent;

    public EventService(DatabaseClient db, ReactiveStringRedisTemplate redis, String stream, int retentionDays,
            java.util.function.Consumer<SecurityEvent> onEvent) {
        this.onEvent = onEvent;
        this.db = db;
        this.redis = redis;
        this.stream = stream;
        this.retentionDays = retentionDays;
    }

    public void start() {
        tasks.add(Mono.defer(this::ensureGroup)
                .thenMany(Flux.defer(() -> poll(ReadOffset.from("0"))))
                .thenMany(Flux.defer(() -> poll(ReadOffset.lastConsumed())).repeat())
                .retryWhen(reactor.util.retry.Retry.backoff(Long.MAX_VALUE, Duration.ofSeconds(1))
                        .maxBackoff(Duration.ofSeconds(30))
                        .doBeforeRetry(s -> log.debug("Event ingestion retry: {}", s.failure().toString())))
                .subscribe());
        tasks.add(Flux.interval(Duration.ofMinutes(1), Duration.ofHours(6))
                .concatMap(t -> purge().onErrorResume(e -> Mono.empty()))
                .subscribe());
    }

    private Mono<Void> ensureGroup() {
        return redis.opsForStream().createGroup(stream, ReadOffset.from("0"), GROUP)
                .onErrorResume(e -> String.valueOf(e.getMessage()).contains("BUSYGROUP")
                        || String.valueOf(e.getCause()).contains("BUSYGROUP") ? Mono.empty() : Mono.error(e))
                .then();
    }

    /** Reads one batch (pending entries when offset is 0, new ones otherwise), stores and acks it. */
    private Flux<Long> poll(ReadOffset offset) {
        StreamReadOptions options = StreamReadOptions.empty().count(200);
        if (!offset.getOffset().equals("0")) {
            options = options.block(Duration.ofSeconds(2));
        }
        return redis.<String, String>opsForStream()
                .read(Consumer.from(GROUP, consumer), options, StreamOffset.create(stream, offset))
                .collectList()
                .filter(batch -> !batch.isEmpty())
                .flatMapMany(batch -> store(batch)
                        .then(redis.opsForStream().acknowledge(stream, GROUP,
                                batch.stream().map(MapRecord::getId).toArray(RecordId[]::new))))
                .onErrorResume(e -> String.valueOf(e.getMessage()).contains("NOGROUP")
                        ? ensureGroup().then(Mono.empty()) : Mono.error(e));
    }

    private Mono<Void> store(List<MapRecord<String, String, String>> batch) {
        return Flux.fromIterable(batch)
                .concatMap(record -> {
                    String text = record.getValue().get("event");
                    if (text == null) {
                        return Mono.empty();
                    }
                    SecurityEvent event;
                    try {
                        event = JSON.readValue(text, SecurityEvent.class);
                    } catch (RuntimeException e) {
                        log.warn("Skipping unreadable event {}: {}", record.getId(), e.toString());
                        return Mono.empty();
                    }
                    SecurityEvent ingested = event;
                    return insert(record.getId().getValue(), event).doOnSuccess(v -> onEvent.accept(ingested));
                })
                .then();
    }

    Mono<Void> insert(String streamId, SecurityEvent e) {
        Integer[] ruleIds = e.matches().stream().map(SecurityEvent.Match::ruleId).distinct().toArray(Integer[]::new);
        String[] categories = e.matches().stream().map(SecurityEvent.Match::category).distinct().toArray(String[]::new);
        var spec = db.sql("INSERT INTO security_event (stream_id, at, request_id, client_ip, country, asn, method, path, "
                        + "host, user_agent, route_id, mode, action, status, score, threshold, rule_ids, categories, matches) "
                        + "VALUES (:sid, :at, :rid, :ip, :country, :asn, :method, :path, :host, :ua, :route, :mode, :action, "
                        + ":status, :score, :threshold, :rules, :cats, :matches) ON CONFLICT (stream_id) DO NOTHING")
                .bind("sid", streamId)
                .bind("at", OffsetDateTime.ofInstant(parse(e.timestamp()), ZoneOffset.UTC))
                .bind("ip", e.clientIp())
                .bind("method", e.method())
                .bind("path", e.path())
                .bind("mode", e.mode().name())
                .bind("action", e.action().name())
                .bind("status", e.status())
                .bind("score", e.anomalyScore())
                .bind("threshold", e.threshold())
                .bind("rules", ruleIds)
                .bind("cats", categories)
                .bind("matches", Json.of(JSON.writeValueAsString(e.matches())));
        spec = bindNullable(spec, "rid", e.requestId(), String.class);
        spec = bindNullable(spec, "country", e.country(), String.class);
        spec = bindNullable(spec, "asn", e.asn(), Long.class);
        spec = bindNullable(spec, "host", e.host(), String.class);
        spec = bindNullable(spec, "ua", e.userAgent(), String.class);
        spec = bindNullable(spec, "route", e.routeId(), String.class);
        return spec.then();
    }

    private static <T> DatabaseClient.GenericExecuteSpec bindNullable(DatabaseClient.GenericExecuteSpec spec,
            String name, @Nullable T value, Class<T> type) {
        return value == null ? spec.bindNull(name, type) : spec.bind(name, value);
    }

    private static Instant parse(String timestamp) {
        try {
            return Instant.parse(timestamp);
        } catch (RuntimeException e) {
            return Instant.now();
        }
    }

    Mono<Void> purge() {
        return db.sql("DELETE FROM security_event WHERE at < now() - make_interval(days => :d)")
                .bind("d", retentionDays).fetch().rowsUpdated()
                .doOnNext(n -> {
                    if (n > 0) {
                        log.info("Deleted {} security events older than {} days", n, retentionDays);
                    }
                })
                .then();
    }

    /** Search filters; null means any. */
    public record Query(@Nullable String from, @Nullable String to, @Nullable String ip, @Nullable String action,
            @Nullable Integer ruleId, @Nullable String category, @Nullable String path, @Nullable String routeId,
            @Nullable String requestId, @Nullable Long beforeId, int limit) {
    }

    public record EventRow(long id, String at, @Nullable String requestId, String clientIp, @Nullable String country,
            @Nullable Long asn, String method, String path, @Nullable String host, @Nullable String userAgent,
            @Nullable String routeId, String mode, String action, int status, int score, int threshold,
            JsonNode matches) {
    }

    public Mono<List<EventRow>> search(Query q) {
        StringBuilder sql = new StringBuilder("SELECT * FROM security_event WHERE true");
        Map<String, Object> binds = new LinkedHashMap<>();
        if (q.from() != null) {
            sql.append(" AND at >= :from");
            binds.put("from", OffsetDateTime.ofInstant(Instant.parse(q.from()), ZoneOffset.UTC));
        }
        if (q.to() != null) {
            sql.append(" AND at < :to");
            binds.put("to", OffsetDateTime.ofInstant(Instant.parse(q.to()), ZoneOffset.UTC));
        }
        if (q.ip() != null) {
            sql.append(" AND client_ip = :ip");
            binds.put("ip", q.ip());
        }
        if (q.action() != null) {
            sql.append(" AND action = :action");
            binds.put("action", q.action());
        }
        if (q.ruleId() != null) {
            sql.append(" AND rule_ids @> ARRAY[:rule]::int[]");
            binds.put("rule", q.ruleId());
        }
        if (q.category() != null) {
            sql.append(" AND categories @> ARRAY[:cat]::text[]");
            binds.put("cat", q.category());
        }
        if (q.path() != null) {
            sql.append(" AND path LIKE :path ESCAPE '\\'");
            binds.put("path", "%" + q.path().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%");
        }
        if (q.routeId() != null) {
            sql.append(" AND route_id = :route");
            binds.put("route", q.routeId());
        }
        if (q.requestId() != null) {
            sql.append(" AND request_id = :reqid");
            binds.put("reqid", q.requestId());
        }
        if (q.beforeId() != null) {
            sql.append(" AND id < :before");
            binds.put("before", q.beforeId());
        }
        sql.append(" ORDER BY id DESC LIMIT :limit");
        binds.put("limit", Math.max(1, Math.min(q.limit(), 500)));
        var spec = db.sql(sql.toString());
        for (var entry : binds.entrySet()) {
            spec = spec.bind(entry.getKey(), entry.getValue());
        }
        return spec.map(EventService::row).all().collectList();
    }

    public Mono<EventRow> byId(long id) {
        return db.sql("SELECT * FROM security_event WHERE id = :id").bind("id", id).map(EventService::row).one();
    }

    private static EventRow row(Readable r) {
        Json matches = r.get("matches", Json.class);
        return new EventRow(r.get("id", Long.class), r.get("at", OffsetDateTime.class).toInstant().toString(),
                r.get("request_id", String.class), r.get("client_ip", String.class), r.get("country", String.class),
                r.get("asn", Long.class), r.get("method", String.class), r.get("path", String.class),
                r.get("host", String.class), r.get("user_agent", String.class), r.get("route_id", String.class),
                r.get("mode", String.class), r.get("action", String.class), intOf(r, "status"), intOf(r, "score"),
                intOf(r, "threshold"), JSON.readTree(matches == null ? "[]" : matches.asString()));
    }

    private static int intOf(Readable r, String column) {
        Integer value = r.get(column, Integer.class);
        return value == null ? 0 : value;
    }

    public record Count(String key, long count) {
    }

    public record IpCount(String ip, @Nullable String country, long count) {
    }

    public record TimePoint(String hour, String action, long count) {
    }

    public record Stats(int hours, List<Count> actions, List<Count> categories, List<Count> rules, List<IpCount> ips,
            List<Count> paths, List<Count> countries, List<TimePoint> timeline) {
    }

    /** Dashboard numbers for the last {@code hours} hours. */
    public Mono<Stats> stats(int hours) {
        OffsetDateTime since = OffsetDateTime.now(ZoneOffset.UTC).minusHours(hours);
        Mono<List<Count>> actions = counts("SELECT action AS k, count(*) AS n FROM security_event WHERE at >= :s "
                + "GROUP BY action ORDER BY n DESC", since);
        Mono<List<Count>> categories = counts("SELECT c AS k, count(*) AS n FROM security_event, unnest(categories) c "
                + "WHERE at >= :s GROUP BY c ORDER BY n DESC LIMIT 15", since);
        Mono<List<Count>> rules = counts("SELECT r::text AS k, count(*) AS n FROM security_event, unnest(rule_ids) r "
                + "WHERE at >= :s GROUP BY r ORDER BY n DESC LIMIT 15", since);
        Mono<List<Count>> paths = counts("SELECT path AS k, count(*) AS n FROM security_event WHERE at >= :s "
                + "GROUP BY path ORDER BY n DESC LIMIT 10", since);
        Mono<List<Count>> countries = counts("SELECT coalesce(country, '??') AS k, count(*) AS n FROM security_event "
                + "WHERE at >= :s GROUP BY 1 ORDER BY n DESC LIMIT 15", since);
        Mono<List<IpCount>> ips = db.sql("SELECT client_ip, max(country) AS country, count(*) AS n FROM security_event "
                        + "WHERE at >= :s GROUP BY client_ip ORDER BY n DESC LIMIT 10").bind("s", since)
                .map(r -> new IpCount(r.get("client_ip", String.class), r.get("country", String.class),
                        r.get("n", Long.class)))
                .all().collectList();
        Mono<List<TimePoint>> timeline = db.sql("SELECT date_trunc('hour', at) AS h, action, count(*) AS n "
                        + "FROM security_event WHERE at >= :s GROUP BY 1, 2 ORDER BY 1").bind("s", since)
                .map(r -> new TimePoint(r.get("h", OffsetDateTime.class).toInstant().toString(),
                        r.get("action", String.class), r.get("n", Long.class)))
                .all().collectList();
        return Mono.zip(List.of(actions, categories, rules, ips, paths, countries, timeline), parts -> {
            @SuppressWarnings("unchecked")
            Stats stats = new Stats(hours, (List<Count>) parts[0], (List<Count>) parts[1], (List<Count>) parts[2],
                    (List<IpCount>) parts[3], (List<Count>) parts[4], (List<Count>) parts[5], (List<TimePoint>) parts[6]);
            return stats;
        });
    }

    private Mono<List<Count>> counts(String sql, OffsetDateTime since) {
        return db.sql(sql).bind("s", since)
                .map(r -> new Count(r.get("k", String.class), r.get("n", Long.class)))
                .all().collectList();
    }

    /** Events per minute over the last hour, newest last (for the live chart). */
    public Mono<List<Long>> lastHourPerMinute() {
        return db.sql("SELECT date_trunc('minute', at) AS m, count(*) AS n FROM security_event "
                        + "WHERE at >= now() - interval '60 minutes' GROUP BY 1")
                .map(r -> Map.entry(r.get("m", OffsetDateTime.class).toInstant(), r.get("n", Long.class)))
                .all().collectMap(Map.Entry::getKey, Map.Entry::getValue)
                .map(byMinute -> {
                    List<Long> result = new ArrayList<>();
                    Instant start = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MINUTES).minus(Duration.ofMinutes(59));
                    for (int i = 0; i < 60; i++) {
                        result.add(byMinute.getOrDefault(start.plus(Duration.ofMinutes(i)), 0L));
                    }
                    return result;
                });
    }

    @Override
    public void close() {
        tasks.dispose();
    }

    @SuppressWarnings("unused")
    private static Range<String> all() {
        return Range.unbounded();
    }
}
