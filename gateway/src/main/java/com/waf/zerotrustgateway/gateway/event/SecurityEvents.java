package com.waf.zerotrustgateway.gateway.event;

import com.waf.zerotrustgateway.core.event.SecurityEvent;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.json.JsonMapper;

/** Sends each event to every publisher and counts it in the metrics. */
public final class SecurityEvents {

    private static final Logger log = LoggerFactory.getLogger(SecurityEvents.class);

    private final List<SecurityEventPublisher> publishers;
    private final MeterRegistry meters;
    private final JsonMapper json = JsonMapper.shared();

    public SecurityEvents(List<SecurityEventPublisher> publishers, MeterRegistry meters) {
        this.publishers = List.copyOf(publishers);
        this.meters = meters;
    }

    public void publish(SecurityEvent event) {
        count(event);
        String text;
        try {
            text = json.writeValueAsString(event);
        } catch (RuntimeException e) {
            log.error("Cannot serialise security event {}", event.requestId(), e);
            return;
        }
        for (SecurityEventPublisher publisher : publishers) {
            try {
                publisher.publish(event, text);
            } catch (RuntimeException e) {
                log.error("Security event publisher {} failed", publisher.getClass().getSimpleName(), e);
            }
        }
    }

    private void count(SecurityEvent event) {
        Counter.builder("waf.events")
                .description("Requests with at least one rule match, by action")
                .tag("action", event.action().name())
                .tag("route", event.routeId() == null ? "none" : event.routeId())
                .register(meters)
                .increment();
        for (SecurityEvent.Match match : event.matches()) {
            Counter.builder("waf.rule.matches")
                    .description("Rule matches, by rule and category")
                    .tag("rule", Integer.toString(match.ruleId()))
                    .tag("category", match.category())
                    .register(meters)
                    .increment();
        }
    }
}
