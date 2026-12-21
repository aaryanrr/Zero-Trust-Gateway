package com.waf.zerotrustgateway.gateway.ban;

import com.waf.zerotrustgateway.core.config.LiveConfigCodec;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import reactor.core.publisher.Mono;

/**
 * Bans live in Redis as {@code waf:ban:<subject>} keys with a TTL, so every gateway enforces them
 * and the admin panel can list and lift them. Blocked requests count as strikes; enough strikes
 * in the window ban the client, and each further ban within a week doubles the duration.
 */
public final class BanService {

    /** KEYS: strikes, ban, ban count. ARGV: threshold, window s, base ban s, max ban s, reason JSON template. */
    private static final RedisScript<Long> STRIKE = RedisScript.of("""
            if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
            local strikes = redis.call('INCR', KEYS[1])
            if strikes == 1 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2])) end
            if strikes < tonumber(ARGV[1]) then return 0 end
            local n = redis.call('INCR', KEYS[3])
            redis.call('EXPIRE', KEYS[3], 604800)
            local seconds = math.min(tonumber(ARGV[3]) * (2 ^ (n - 1)), tonumber(ARGV[4]))
            seconds = math.floor(seconds)
            local reason = string.gsub(ARGV[5], '__SECONDS__', tostring(seconds))
            redis.call('SET', KEYS[2], reason, 'EX', seconds)
            redis.call('DEL', KEYS[1])
            return seconds
            """, Long.class);

    private final ReactiveStringRedisTemplate redis;

    public BanService(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    public static String banKey(String subject) {
        return LiveConfigCodec.BAN_PREFIX + subject;
    }

    /**
     * Records a strike. Emits the ban duration in seconds if this strike caused a ban, else 0.
     */
    public Mono<Long> strike(String subject, WafPolicy.AutoBanPolicy policy, String reason) {
        if (!policy.enabled()) {
            return Mono.just(0L);
        }
        String json = reasonJson(reason, "auto", "__SECONDS__");
        return redis.execute(STRIKE,
                        List.of("waf:strikes:" + subject, banKey(subject), "waf:bancount:" + subject),
                        List.of(Integer.toString(policy.strikeThreshold()), Integer.toString(policy.strikeWindowSeconds()),
                                Integer.toString(policy.banSeconds()), Integer.toString(policy.maxBanSeconds()), json))
                .next()
                .defaultIfEmpty(0L);
    }

    /** Bans the subject right away (honeypot, rate limit with action BAN). */
    public Mono<Boolean> ban(String subject, long seconds, String reason) {
        return redis.opsForValue().set(banKey(subject), reasonJson(reason, "auto", Long.toString(seconds)),
                java.time.Duration.ofSeconds(seconds));
    }

    static String reasonJson(String reason, String by, String seconds) {
        return LiveConfigCodec.mapper().writeValueAsString(Map.of(
                "reason", reason, "by", by, "createdAt", Instant.now().toString(), "seconds", seconds));
    }
}
