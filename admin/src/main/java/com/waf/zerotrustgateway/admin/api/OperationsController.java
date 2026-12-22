package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.audit.AuditService;
import com.waf.zerotrustgateway.admin.security.AdminSession;
import com.waf.zerotrustgateway.admin.security.ClientIp;
import com.waf.zerotrustgateway.admin.security.Role;
import com.waf.zerotrustgateway.core.config.LiveConfigCodec;
import com.waf.zerotrustgateway.core.net.CidrBlock;
import com.waf.zerotrustgateway.core.net.ClientKeys;
import com.waf.zerotrustgateway.core.net.IpAddresses;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Bans (stored in Redis by the gateways) and gateway status. */
@RestController
@RequestMapping("/api")
public class OperationsController {

    private final ReactiveStringRedisTemplate redis;
    private final AuditService audit;
    private final ClientIp clientIp;

    public OperationsController(ReactiveStringRedisTemplate redis, AuditService audit, ClientIp clientIp) {
        this.redis = redis;
        this.audit = audit;
        this.clientIp = clientIp;
    }

    public record Ban(String subject, long secondsLeft, @Nullable String reason, @Nullable String by,
            @Nullable String createdAt) {
    }

    public record BanRequest(@Nullable String subject, @Nullable Long seconds, @Nullable String reason) {
    }

    @GetMapping("/bans")
    public Mono<List<Ban>> bans(ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return redis.scan(ScanOptions.scanOptions().match(LiveConfigCodec.BAN_PREFIX + "*").count(1000).build())
                .take(5000)
                .flatMap(key -> Mono.zip(redis.opsForValue().get(key).defaultIfEmpty("{}"),
                        redis.getExpire(key).defaultIfEmpty(Duration.ZERO))
                        .map(t -> {
                            JsonNode reason = parse(t.getT1());
                            return new Ban(key.substring(LiveConfigCodec.BAN_PREFIX.length()), t.getT2().toSeconds(),
                                    text(reason, "reason"), text(reason, "by"), text(reason, "createdAt"));
                        }))
                .sort(Comparator.comparingLong(Ban::secondsLeft).reversed())
                .collectList();
    }

    @PostMapping("/bans")
    public Mono<Ban> ban(@RequestBody BanRequest body, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.OPERATOR);
        String subject = subject(body.subject());
        long seconds = body.seconds() == null ? 3600 : body.seconds();
        if (seconds < 1 || seconds > 365L * 86_400) {
            return Mono.error(ApiException.badRequest("Ban duration must be 1 second to 1 year"));
        }
        String reason = body.reason() == null || body.reason().isBlank() ? "manual" : body.reason().strip();
        String value = JsonMapper.shared().writeValueAsString(Map.of("reason", reason, "by", me.username(),
                "createdAt", Instant.now().toString(), "seconds", Long.toString(seconds)));
        return redis.opsForValue().set(LiveConfigCodec.BAN_PREFIX + subject, value, Duration.ofSeconds(seconds))
                .then(audit.record(me.username(), clientIp.of(exchange), "BAN_ADDED", subject,
                        Map.of("seconds", seconds, "reason", reason)))
                .thenReturn(new Ban(subject, seconds, reason, me.username(), Instant.now().toString()));
    }

    @DeleteMapping("/bans")
    public Mono<Map<String, Boolean>> unban(@RequestParam String subject, ServerWebExchange exchange) {
        AdminSession me = Auth.require(exchange, Role.OPERATOR);
        String s = subject(subject);
        return redis.delete(LiveConfigCodec.BAN_PREFIX + s, "waf:strikes:" + s, "waf:bancount:" + s)
                .then(audit.record(me.username(), clientIp.of(exchange), "BAN_REMOVED", s, null))
                .thenReturn(Map.of("ok", true));
    }

    @GetMapping("/gateways")
    public Mono<List<JsonNode>> gateways(ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return redis.scan(ScanOptions.scanOptions().match(LiveConfigCodec.GATEWAY_STATUS_PREFIX + "*").count(100).build())
                .flatMap(key -> redis.opsForValue().get(key))
                .map(OperationsController::parse)
                .collectList();
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP");
    }

    /** Bans are keyed like the gateway keys them: IPv4 as is, IPv6 by /64. */
    static String subject(@Nullable String value) {
        if (value == null || value.isBlank()) {
            throw ApiException.badRequest("subject (an IP address) is required");
        }
        String v = value.strip();
        if (v.contains("/")) {
            CidrBlock.parse(v); // validates
            return v;
        }
        return IpAddresses.parseStrict(v).map(a -> ClientKeys.subject(a, 64))
                .orElseThrow(() -> ApiException.badRequest("Not an IP address: " + v));
    }

    private static JsonNode parse(String json) {
        try {
            return JsonMapper.shared().readTree(json);
        } catch (RuntimeException e) {
            return JsonMapper.shared().createObjectNode();
        }
    }

    private static @Nullable String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asString();
    }
}
