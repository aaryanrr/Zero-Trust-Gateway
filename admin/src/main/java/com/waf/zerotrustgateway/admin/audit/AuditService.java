package com.waf.zerotrustgateway.admin.audit;

import io.r2dbc.postgresql.codec.Json;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

/** Who changed what, when and from where. Written for every change and every sign-in attempt. */
public final class AuditService {

    private static final Logger log = LoggerFactory.getLogger("waf.audit");

    private final DatabaseClient db;

    public AuditService(DatabaseClient db) {
        this.db = db;
    }

    public record Entry(long id, String at, @Nullable String username, @Nullable String clientIp, String action,
            @Nullable String target, @Nullable Object details) {
    }

    public Mono<Void> record(@Nullable String username, String clientIp, String action, @Nullable String target,
            @Nullable Map<String, ?> details) {
        String json = details == null ? null : JsonMapper.shared().writeValueAsString(details);
        log.info("{} {} {} {} {}", username, clientIp, action, target, json == null ? "" : json);
        var spec = db.sql("INSERT INTO audit_log (username, client_ip, action, target, details) VALUES (:u, :ip, :a, :t, :d)")
                .bind("ip", clientIp).bind("a", action);
        spec = username == null ? spec.bindNull("u", String.class) : spec.bind("u", username);
        spec = target == null ? spec.bindNull("t", String.class) : spec.bind("t", target);
        spec = json == null ? spec.bindNull("d", Json.class) : spec.bind("d", Json.of(json));
        return spec.then();
    }

    public Mono<List<Entry>> recent(int limit, @Nullable Long beforeId) {
        String where = beforeId == null ? "" : " WHERE id < :before";
        var spec = db.sql("SELECT id, at, username, client_ip, action, target, details FROM audit_log" + where
                + " ORDER BY id DESC LIMIT :limit").bind("limit", limit);
        if (beforeId != null) {
            spec = spec.bind("before", beforeId);
        }
        return spec.map(row -> {
            Json details = row.get("details", Json.class);
            return new Entry(row.get("id", Long.class), row.get("at", OffsetDateTime.class).toInstant().toString(),
                    row.get("username", String.class), row.get("client_ip", String.class),
                    row.get("action", String.class), row.get("target", String.class),
                    details == null ? null : JsonMapper.shared().readTree(details.asString()));
        }).all().collectList();
    }
}
