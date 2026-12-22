package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.audit.AuditService;
import com.waf.zerotrustgateway.admin.events.EventService;
import com.waf.zerotrustgateway.admin.security.Role;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@RestController
@RequestMapping("/api")
public class EventController {

    private final EventService events;
    private final AuditService audit;

    public EventController(EventService events, AuditService audit) {
        this.events = events;
        this.audit = audit;
    }

    @GetMapping("/events")
    public Mono<List<EventService.EventRow>> search(
            @RequestParam(required = false) @Nullable String from,
            @RequestParam(required = false) @Nullable String to,
            @RequestParam(required = false) @Nullable String ip,
            @RequestParam(required = false) @Nullable String action,
            @RequestParam(required = false) @Nullable Integer ruleId,
            @RequestParam(required = false) @Nullable String category,
            @RequestParam(required = false) @Nullable String path,
            @RequestParam(required = false) @Nullable String routeId,
            @RequestParam(required = false) @Nullable String requestId,
            @RequestParam(required = false) @Nullable Long beforeId,
            @RequestParam(defaultValue = "100") int limit,
            ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        time(from);
        time(to);
        return events.search(new EventService.Query(blank(from), blank(to), blank(ip), blank(action), ruleId,
                blank(category), blank(path), blank(routeId), blank(requestId), beforeId, limit));
    }

    @GetMapping("/events/{id}")
    public Mono<EventService.EventRow> event(@PathVariable long id, ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return events.byId(id).switchIfEmpty(Mono.error(ApiException.notFound("No such event")));
    }

    @GetMapping("/stats")
    public Mono<EventService.Stats> stats(@RequestParam(defaultValue = "24") int hours, ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return events.stats(Math.max(1, Math.min(hours, 24 * 90)));
    }

    @GetMapping("/stats/last-hour")
    public Mono<Map<String, List<Long>>> lastHour(ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return events.lastHourPerMinute().map(list -> Map.of("perMinute", list));
    }

    @GetMapping("/audit")
    public Mono<List<AuditService.Entry>> audit(@RequestParam(defaultValue = "100") int limit,
            @RequestParam(required = false) @Nullable Long beforeId, ServerWebExchange exchange) {
        Auth.require(exchange, Role.ADMIN);
        return audit.recent(Math.max(1, Math.min(limit, 500)), beforeId);
    }

    private static @Nullable String blank(@Nullable String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    private static void time(@Nullable String value) {
        if (value != null && !value.isBlank()) {
            try {
                Instant.parse(value.strip());
            } catch (DateTimeParseException e) {
                throw ApiException.badRequest("Times must be ISO-8601, e.g. 2030-01-01T00:00:00Z");
            }
        }
    }
}
