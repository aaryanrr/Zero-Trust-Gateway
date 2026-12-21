package com.waf.zerotrustgateway.gateway.ratelimit;

import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import com.waf.zerotrustgateway.gateway.ban.BanService;
import java.util.ArrayList;
import java.util.List;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import reactor.core.publisher.Mono;

/**
 * One Redis round trip per request: checks the ban key, then counts the request against every
 * matching rule with a sliding window (current window plus the weighted previous one), stopping
 * at the first rule that is over its limit.
 */
public final class RateLimiter {

    /** KEYS[1] = ban key. ARGV[1] = now ms, then (key, limit, window ms) per rule. */
    @SuppressWarnings("rawtypes")
    private static final RedisScript<List> SCRIPT = RedisScript.of("""
            local ban = redis.call('PTTL', KEYS[1])
            if ban > 0 then return {1, ban, 0} end
            local now = tonumber(ARGV[1])
            for i = 2, #ARGV, 3 do
              local limit = tonumber(ARGV[i + 1])
              local window = tonumber(ARGV[i + 2])
              local current = math.floor(now / window)
              local ck = ARGV[i] .. ':' .. current
              local count = redis.call('INCR', ck)
              if count == 1 then redis.call('PEXPIRE', ck, window * 2) end
              local previous = tonumber(redis.call('GET', ARGV[i] .. ':' .. (current - 1)) or '0')
              local weight = 1 - ((now % window) / window)
              local estimate = math.floor(previous * weight) + count
              if estimate > limit then return {2, window - (now % window), (i - 2) / 3} end
            end
            return {0, 0, 0}
            """, List.class);

    private final ReactiveStringRedisTemplate redis;

    public RateLimiter(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    public enum Outcome { ALLOWED, BANNED, LIMITED }

    /**
     * @param retryAfterMillis ban time left, or time until the window rolls over
     * @param rule the exceeded rule, if LIMITED
     */
    public record Result(Outcome outcome, long retryAfterMillis, RateLimitRule rule) {
    }

    /** A rule paired with the counter key for this request. */
    public record Counter(RateLimitRule rule, String key) {
    }

    public Mono<Result> check(String subject, List<Counter> counters) {
        List<String> args = new ArrayList<>();
        args.add(Long.toString(System.currentTimeMillis()));
        for (Counter counter : counters) {
            args.add(counter.key());
            args.add(Integer.toString(counter.rule().limit()));
            args.add(Long.toString(counter.rule().windowSeconds() * 1000L));
        }
        return redis.execute(SCRIPT, List.of(BanService.banKey(subject)), args)
                .next()
                .map(raw -> {
                    long code = ((Number) raw.get(0)).longValue();
                    long retry = ((Number) raw.get(1)).longValue();
                    int index = ((Number) raw.get(2)).intValue();
                    if (code == 1) {
                        return new Result(Outcome.BANNED, retry, null);
                    }
                    if (code == 2) {
                        return new Result(Outcome.LIMITED, retry, counters.get(index).rule());
                    }
                    return new Result(Outcome.ALLOWED, 0, null);
                });
    }
}
