package com.waf.zerotrustgateway.gateway.event;

import com.waf.zerotrustgateway.core.event.SecurityEvent;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.RedisStreamCommands.XAddOptions;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;

/**
 * Appends events to a capped Redis stream that the admin panel reads. Fire and forget: if Redis is
 * down the event still reaches the log, and a warning is logged at most once a minute.
 */
public final class RedisStreamSecurityEventPublisher implements SecurityEventPublisher {

    private static final Logger log = LoggerFactory.getLogger(RedisStreamSecurityEventPublisher.class);
    private static final long WARN_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

    private final ReactiveStringRedisTemplate redis;
    private final String key;
    private final XAddOptions options;
    private final AtomicLong lastWarning = new AtomicLong(System.nanoTime() - WARN_INTERVAL_NANOS);

    public RedisStreamSecurityEventPublisher(ReactiveStringRedisTemplate redis, String key, long maxLength) {
        this.redis = redis;
        this.key = key;
        this.options = XAddOptions.maxlen(maxLength).approximateTrimming(true);
    }

    @Override
    public void publish(SecurityEvent event, String json) {
        redis.opsForStream()
                .add(key, Map.of("event", json), options)
                .timeout(Duration.ofSeconds(2))
                .subscribe(id -> { }, this::warn);
    }

    private void warn(Throwable error) {
        long now = System.nanoTime();
        long last = lastWarning.get();
        if (now - last >= WARN_INTERVAL_NANOS && lastWarning.compareAndSet(last, now)) {
            log.warn("Cannot write security events to Redis stream '{}': {}", key, error.toString());
        }
    }
}
