package com.waf.zerotrustgateway.gateway.live;

import com.waf.zerotrustgateway.core.config.LiveConfig;
import com.waf.zerotrustgateway.core.config.LiveConfigCodec;
import com.waf.zerotrustgateway.gateway.config.WafProperties;
import com.waf.zerotrustgateway.gateway.geo.GeoService;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyFactory;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyHolder;
import com.waf.zerotrustgateway.gateway.reputation.FeedService;
import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.ReactiveRedisMessageListenerContainer;
import reactor.core.Disposable;
import reactor.core.Disposables;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Applies the admin panel's config: reads {@code waf:config} at start, again whenever
 * {@code waf:config:changed} is published, and every poll interval in case a message was missed.
 * A config that fails to build is reported and ignored; the gateway keeps its current policy.
 *
 * <p>Also writes a heartbeat to {@code waf:gateway:<instance>} every 10 seconds, which the admin
 * panel shows as gateway status.
 */
public final class LiveConfigService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(LiveConfigService.class);

    private final WafProperties properties;
    private final WafPolicyHolder holder;
    private final ReactiveStringRedisTemplate redis;
    private final ReactiveRedisConnectionFactory connections;
    private final FeedService feeds;
    private final GeoService geo;
    private final boolean abuseIpDb;
    private final String instanceId;
    private final Instant startedAt = Instant.now();
    private final Disposable.Composite subscriptions = Disposables.composite();
    private volatile @Nullable ReactiveRedisMessageListenerContainer container;
    private volatile long appliedVersion;
    private volatile @Nullable String lastError;
    private volatile @Nullable Instant appliedAt;
    private volatile @Nullable String appliedJson;

    public LiveConfigService(WafProperties properties, WafPolicyHolder holder, ReactiveStringRedisTemplate redis,
            ReactiveRedisConnectionFactory connections, FeedService feeds, GeoService geo, boolean abuseIpDb) {
        this.properties = properties;
        this.holder = holder;
        this.redis = redis;
        this.connections = connections;
        this.feeds = feeds;
        this.geo = geo;
        this.abuseIpDb = abuseIpDb;
        this.instanceId = hostname() + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

    public String instanceId() {
        return instanceId;
    }

    public void start() {
        if (properties.liveConfig().enabled()) {
            reload().block(Duration.ofSeconds(3));
            try {
                ReactiveRedisMessageListenerContainer c = new ReactiveRedisMessageListenerContainer(connections);
                container = c;
                subscriptions.add(c.receive(ChannelTopic.of(LiveConfigCodec.CHANNEL))
                        .flatMap(message -> reload())
                        .retryWhen(reactor.util.retry.Retry.backoff(Long.MAX_VALUE, Duration.ofSeconds(1))
                                .maxBackoff(Duration.ofSeconds(30)))
                        .subscribe());
            } catch (RuntimeException e) {
                log.warn("Cannot subscribe to config changes yet ({}); polling only", e.toString());
            }
            subscriptions.add(Flux.interval(properties.liveConfig().pollInterval())
                    .onBackpressureDrop()
                    .concatMap(tick -> reload())
                    .subscribe());
        }
        subscriptions.add(Flux.interval(Duration.ZERO, Duration.ofSeconds(10))
                .onBackpressureDrop()
                .concatMap(tick -> heartbeat())
                .subscribe());
    }

    /** Reads and applies the live config. Never errors. */
    Mono<Void> reload() {
        return redis.opsForValue().get(LiveConfigCodec.KEY)
                .timeout(Duration.ofSeconds(2))
                .doOnNext(this::apply)
                .onErrorResume(e -> {
                    log.debug("Live config not readable: {}", e.toString());
                    return Mono.empty();
                })
                .then();
    }

    synchronized void apply(String json) {
        if (json.equals(appliedJson)) {
            return;
        }
        try {
            LiveConfig config = LiveConfigCodec.read(json);
            WafPolicy policy = WafPolicyFactory.build(properties, config);
            holder.replace(policy);
            appliedJson = json;
            appliedVersion = config.version();
            appliedAt = Instant.now();
            lastError = null;
            log.info("Applied live config version {} (by {})", config.version(), config.updatedBy());
            // Report at once, so the admin panel shows the new version without waiting for the next heartbeat.
            heartbeat().onErrorResume(e -> Mono.empty()).subscribe();
        } catch (RuntimeException e) {
            appliedJson = json; // do not retry the same broken config every poll
            lastError = e.getMessage() == null ? e.toString() : e.getMessage();
            log.error("Rejected live config: {}", lastError);
        }
    }

    private Mono<Void> heartbeat() {
        Map<String, Object> status = new LinkedHashMap<>();
        WafPolicy policy = holder.get();
        status.put("instanceId", instanceId);
        status.put("startedAt", startedAt.toString());
        status.put("heartbeatAt", Instant.now().toString());
        status.put("configVersion", appliedVersion);
        status.put("configAppliedAt", appliedAt == null ? null : appliedAt.toString());
        status.put("configError", lastError);
        status.put("mode", policy.defaults().mode().name());
        status.put("paranoiaLevel", policy.defaults().options().paranoiaLevel());
        status.put("anomalyThreshold", policy.defaults().options().anomalyThreshold());
        status.put("rules", policy.inspector().ruleEngine().ruleSet().rules().size());
        status.put("feeds", feeds.status());
        status.put("geoCountry", geo.hasCountry());
        status.put("geoAsn", geo.hasAsn());
        status.put("abuseIpDb", abuseIpDb);
        String json = LiveConfigCodec.mapper().writeValueAsString(status);
        return redis.opsForValue()
                .set(LiveConfigCodec.GATEWAY_STATUS_PREFIX + instanceId, json, Duration.ofSeconds(35))
                .timeout(Duration.ofSeconds(2))
                .onErrorResume(e -> Mono.empty())
                .then();
    }

    private static String hostname() {
        try {
            return InetAddress.getLocalHost().getHostName().replaceAll("[^A-Za-z0-9.-]", "");
        } catch (Exception e) {
            return "gateway";
        }
    }

    @Override
    public void close() {
        subscriptions.dispose();
        ReactiveRedisMessageListenerContainer c = container;
        if (c != null) {
            c.destroyLater().subscribe();
        }
    }
}
