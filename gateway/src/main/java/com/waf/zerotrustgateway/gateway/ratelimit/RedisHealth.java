package com.waf.zerotrustgateway.gateway.ratelimit;

import java.time.Duration;

/**
 * A tiny circuit breaker for per-request Redis calls: after a failure, callers skip Redis for a
 * few seconds instead of each waiting for a timeout, so a Redis outage costs no latency.
 */
public final class RedisHealth {

    private static final long OPEN_NANOS = Duration.ofSeconds(5).toNanos();

    private volatile long skipUntil = System.nanoTime() - 1;

    public boolean available() {
        return System.nanoTime() - skipUntil >= 0;
    }

    public void failed() {
        skipUntil = System.nanoTime() + OPEN_NANOS;
    }
}
