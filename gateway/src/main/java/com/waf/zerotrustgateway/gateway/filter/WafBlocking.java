package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.gateway.ban.BanService;
import com.waf.zerotrustgateway.gateway.event.SecurityEvents;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** Rejecting a request, reporting it, and counting it towards an automatic ban. */
public final class WafBlocking {

    private static final Logger log = LoggerFactory.getLogger(WafBlocking.class);

    private final SecurityEvents events;
    private final BanService bans;

    public WafBlocking(SecurityEvents events, BanService bans) {
        this.events = events;
        this.bans = bans;
    }

    public SecurityEvents events() {
        return events;
    }

    /** Publishes a BLOCKED event and sends the error response. */
    public Mono<Void> reject(ServerWebExchange exchange, HttpStatus status, int score, int threshold,
            List<RuleMatch> matches, boolean strike) {
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.BLOCK);
        events.publish(SecurityEventFactory.create(exchange, mode, SecurityEvent.Action.BLOCKED, status.value(), score,
                threshold, matches));
        if (strike) {
            strike(exchange, matches.isEmpty() ? "blocked" : matches.get(0).ruleName());
        }
        return WafResponses.reject(exchange, status);
    }

    public Mono<Void> reject(ServerWebExchange exchange, HttpStatus status, RuleMatch match, boolean strike) {
        return reject(exchange, status, match.score(), match.score(), List.of(match), strike);
    }

    /** Counts a strike in the background; publishes a BANNED event if it triggers a ban. */
    public void strike(ServerWebExchange exchange, String reason) {
        WafPolicy policy = GatewayAttributes.policy(exchange);
        String subject = exchange.getAttribute(GatewayAttributes.SUBJECT);
        if (policy == null || subject == null || GatewayAttributes.allowlisted(exchange) || !policy.autoBan().enabled()) {
            return;
        }
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.BLOCK);
        bans.strike(subject, policy.autoBan(), reason)
                .filter(seconds -> seconds > 0)
                .subscribe(seconds -> banned(exchange, mode, subject, seconds,
                                "after " + policy.autoBan().strikeThreshold() + " blocked requests"),
                        e -> log.debug("Strike for {} not recorded: {}", subject, e.toString()));
    }

    /** Bans now (honeypot, rate limit with action BAN). */
    public void banNow(ServerWebExchange exchange, long seconds, String reason) {
        String subject = exchange.getAttribute(GatewayAttributes.SUBJECT);
        if (subject == null || GatewayAttributes.allowlisted(exchange)) {
            return;
        }
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.BLOCK);
        bans.ban(subject, seconds, reason)
                .subscribe(ok -> banned(exchange, mode, subject, seconds, reason),
                        e -> log.warn("Cannot ban {}: {}", subject, e.toString()));
    }

    private void banned(ServerWebExchange exchange, WafMode mode, String subject, long seconds, String reason) {
        RuleMatch match = com.waf.zerotrustgateway.core.engine.EngineRules.IP_BANNED.match("CLIENT",
                subject + " banned for " + seconds + "s " + reason);
        events.publish(SecurityEventFactory.create(exchange, mode, SecurityEvent.Action.BANNED, 0, match.score(),
                match.score(), List.of(match)));
    }
}
