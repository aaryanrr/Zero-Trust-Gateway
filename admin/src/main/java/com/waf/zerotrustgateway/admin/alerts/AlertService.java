package com.waf.zerotrustgateway.admin.alerts;

import com.waf.zerotrustgateway.admin.config.AdminProperties;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

/**
 * Collects blocked and banned events and posts one summary per interval to a webhook (Slack,
 * Discord, Teams or plain JSON). Summaries, not one message per event: an attack of thousands of
 * requests becomes one readable message instead of a flood.
 */
public final class AlertService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(AlertService.class);

    private final AdminProperties.Alerts config;
    private final Set<String> actions;
    private final WebClient client;
    private final Object lock = new Object();
    private Window window = new Window();
    private @Nullable Disposable timer;

    private static final class Window {
        final Instant start = Instant.now();
        long total;
        final Map<String, Long> byAction = new HashMap<>();
        final Map<String, Long> byIp = new HashMap<>();
        final Map<String, Long> byRule = new HashMap<>();
        final Map<String, Long> byPath = new HashMap<>();
    }

    public record Summary(String from, String to, long total, Map<String, Long> actions, Map<String, Long> topIps,
            Map<String, Long> topRules, Map<String, Long> topPaths, @Nullable String panelUrl) {
    }

    public AlertService(AdminProperties.Alerts config, WebClient.Builder builder) {
        this.config = config;
        this.actions = Set.copyOf(config.actions());
        this.client = builder.build();
    }

    public boolean enabled() {
        return config.webhookUrl() != null;
    }

    public void start() {
        if (!enabled()) {
            return;
        }
        log.info("Alerts: posting a summary to the {} webhook at most every {}", config.format(), config.interval());
        timer = Flux.interval(config.interval(), config.interval())
                .onBackpressureDrop()
                .concatMap(t -> flush().onErrorResume(e -> {
                    log.warn("Alert webhook failed: {}", e.toString());
                    return Mono.empty();
                }))
                .subscribe();
    }

    /** Counts an ingested event. */
    public void record(SecurityEvent event) {
        if (!enabled() || !actions.contains(event.action().name())) {
            return;
        }
        synchronized (lock) {
            Window w = window;
            w.total++;
            w.byAction.merge(event.action().name(), 1L, Long::sum);
            w.byIp.merge(event.clientIp() + (event.country() == null ? "" : " (" + event.country() + ")"), 1L, Long::sum);
            for (SecurityEvent.Match m : event.matches()) {
                w.byRule.merge(m.ruleId() + " " + m.name(), 1L, Long::sum);
            }
            w.byPath.merge(event.path().length() > 80 ? event.path().substring(0, 80) + "…" : event.path(), 1L, Long::sum);
        }
    }

    /** Sends the current window if it has enough events, then starts a new one. */
    public Mono<Void> flush() {
        Window w;
        synchronized (lock) {
            w = window;
            window = new Window();
        }
        if (w.total < config.minEvents()) {
            return Mono.empty();
        }
        Summary summary = new Summary(w.start.toString(), Instant.now().toString(), w.total, w.byAction,
                top(w.byIp), top(w.byRule), top(w.byPath), config.panelUrl());
        return client.post().uri(config.webhookUrl())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(JsonMapper.shared().writeValueAsString(payload(summary)))
                .retrieve()
                .toBodilessEntity()
                .timeout(Duration.ofSeconds(10))
                .then();
    }

    Object payload(Summary s) {
        String text = text(s);
        return switch (config.format()) {
            case "DISCORD" -> Map.of("content", text.length() > 1900 ? text.substring(0, 1900) + "…" : text);
            case "TEAMS" -> Map.of("text", text.replace("\n", "  \n"));
            case "JSON" -> s;
            default -> Map.of("text", text);
        };
    }

    static String text(Summary s) {
        StringBuilder sb = new StringBuilder();
        String actions = s.actions().entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .map(e -> e.getValue() + " " + e.getKey().toLowerCase())
                .collect(Collectors.joining(", "));
        sb.append("*Zero Trust Gateway*: ").append(s.total()).append(" security events (").append(actions).append(")\n");
        section(sb, "Top clients", s.topIps());
        section(sb, "Top rules", s.topRules());
        section(sb, "Top paths", s.topPaths());
        if (s.panelUrl() != null) {
            sb.append("\nDetails: ").append(s.panelUrl()).append("/events");
        }
        return sb.toString();
    }

    private static void section(StringBuilder sb, String title, Map<String, Long> values) {
        if (values.isEmpty()) {
            return;
        }
        sb.append('\n').append(title).append(":\n");
        values.forEach((k, v) -> sb.append("• ").append(k.replace("*", "").replace("`", "")).append(": ").append(v).append('\n'));
    }

    private static Map<String, Long> top(Map<String, Long> counts) {
        Map<String, Long> result = new LinkedHashMap<>();
        counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder()).thenComparing(Map.Entry.comparingByKey()))
                .limit(5)
                .forEach(e -> result.put(e.getKey(), e.getValue()));
        return result;
    }

    @Override
    public void close() {
        if (timer != null) {
            timer.dispose();
        }
    }

    @SuppressWarnings("unused")
    private static List<String> none() {
        return List.of();
    }
}
