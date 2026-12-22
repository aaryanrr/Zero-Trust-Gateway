package com.waf.zerotrustgateway.core.ratelimit;

import java.util.Locale;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * "At most {@code limit} requests per {@code windowSeconds} per key", for requests that match
 * the path prefix and methods. Counted with a sliding window in Redis, shared by all gateways.
 *
 * @param id short name, shown in events and used in the Redis key
 * @param pathPrefix only paths at or below this one (segment-aware); null means all
 * @param methods only these methods; empty means all
 * @param key what is counted: {@code IP} (the client, IPv6 cut to /64), {@code IP_PATH} (client
 *     and exact path) or {@code HEADER:name} (a header value, e.g. an API key, falling back to the IP)
 * @param action REJECT answers 429; BAN also bans the client for {@code banSeconds}
 */
public record RateLimitRule(
        String id,
        @Nullable String pathPrefix,
        Set<String> methods,
        String key,
        int limit,
        int windowSeconds,
        Action action,
        int banSeconds) {

    public enum Action { REJECT, BAN }

    public RateLimitRule {
        if (id == null || !id.matches("[A-Za-z0-9_.-]{1,64}")) {
            throw new IllegalArgumentException("Rate limit id must be 1-64 of [A-Za-z0-9_.-]: " + id);
        }
        if (limit < 1 || windowSeconds < 1 || windowSeconds > 86_400) {
            throw new IllegalArgumentException("Rate limit " + id + ": limit >= 1 and window 1-86400 s required");
        }
        if (pathPrefix != null && !pathPrefix.startsWith("/")) {
            throw new IllegalArgumentException("Rate limit " + id + ": path-prefix must start with '/'");
        }
        methods = methods == null ? Set.of()
                : Set.copyOf(methods.stream().map(m -> m.toUpperCase(Locale.ROOT)).toList());
        key = key == null || key.isBlank() ? "IP" : key.strip();
        String upper = key.toUpperCase(Locale.ROOT);
        if (!upper.equals("IP") && !upper.equals("IP_PATH") && !upper.startsWith("HEADER:")) {
            throw new IllegalArgumentException("Rate limit " + id + ": key must be IP, IP_PATH or HEADER:<name>");
        }
        action = action == null ? Action.REJECT : action;
        if (action == Action.BAN && banSeconds < 1) {
            banSeconds = 900;
        }
    }

    public boolean appliesTo(String method, String path) {
        if (!methods.isEmpty() && !methods.contains(method)) {
            return false;
        }
        if (pathPrefix == null || pathPrefix.equals("/")) {
            return true;
        }
        String prefix = pathPrefix.endsWith("/") ? pathPrefix.substring(0, pathPrefix.length() - 1) : pathPrefix;
        return path.equals(prefix) || path.startsWith(prefix + "/");
    }
}
