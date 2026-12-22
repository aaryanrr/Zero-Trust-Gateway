package com.waf.zerotrustgateway.core.event;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * One flagged request, as the gateway reports it to the log and to the admin panel (through the
 * Redis stream {@code waf:events}). It never carries bodies, cookies or the query string: only
 * the short, sanitised snippets that matched.
 *
 * @param timestamp ISO-8601 instant
 * @param action what the WAF did
 * @param status HTTP status returned to the client, or 0 if the request was forwarded
 */
public record SecurityEvent(
        String timestamp,
        String requestId,
        String clientIp,
        @Nullable String country,
        @Nullable Long asn,
        String method,
        String path,
        @Nullable String host,
        @Nullable String userAgent,
        @Nullable String routeId,
        WafMode mode,
        Action action,
        int status,
        int anomalyScore,
        int threshold,
        List<Match> matches) {

    private static final int MAX_FIELD = 512;

    public SecurityEvent {
        path = clip(path);
        host = host == null ? null : clip(host);
        userAgent = userAgent == null ? null : clip(userAgent);
        matches = List.copyOf(matches);
    }

    public enum Action {
        /** The request was rejected. */
        BLOCKED,
        /** DETECT mode: the request would have been blocked but was forwarded. */
        DETECTED,
        /** Matches below the anomaly threshold: forwarded. */
        LOGGED,
        /** The client was banned (repeat offender, honeypot or rate limit). */
        BANNED,
        /** The client was sent a proof-of-work challenge. */
        CHALLENGED
    }

    public record Match(int ruleId, String name, String category, String severity, String target, String matched) {

        public static Match of(RuleMatch match) {
            return new Match(match.ruleId(), match.ruleName(), match.category().name(), match.severity().name(),
                    match.target(), match.matched());
        }
    }

    private static String clip(String value) {
        String text = value.length() > MAX_FIELD ? value.substring(0, MAX_FIELD) + "..." : value;
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            out.append(Character.isISOControl(c) ? '?' : c);
        }
        return out.toString();
    }
}
