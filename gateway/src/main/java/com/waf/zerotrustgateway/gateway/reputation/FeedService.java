package com.waf.zerotrustgateway.gateway.reputation;

import com.waf.zerotrustgateway.core.ip.FeedParser;
import com.waf.zerotrustgateway.core.net.IpSet;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.scheduler.Schedulers;

/**
 * Downloads IP blocklists and keeps them in memory for fast lookups.
 *
 * <p>Several gateways share one download through Redis: the first to see a feed is due takes a
 * lock, downloads it and stores the parsed list in Redis; the others load that copy. This keeps
 * rate-limited sources (AbuseIPDB allows 5 blacklist calls a day on the free plan) within their
 * limits. Each list is also saved to disk, so a restart without network still has data.
 */
public final class FeedService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(FeedService.class);
    private static final Duration REDIS_TIMEOUT = Duration.ofSeconds(5);
    private static final int MAX_FEED_BYTES = 64 * 1024 * 1024;

    /** A list to download. */
    public record Feed(String name, String url, Duration refresh, Map<String, String> headers) {
    }

    /** What a gateway reports about a feed. */
    public record Status(String name, int entries, @Nullable String fetchedAt, @Nullable String lastError,
            @Nullable String lastAttempt) {
    }

    private record State(IpSet set, int entries, @Nullable Instant fetchedAt, @Nullable String lastError,
            @Nullable Instant lastAttempt) {
    }

    private final List<Feed> feeds;
    private final Path cacheDir;
    private final @Nullable ReactiveStringRedisTemplate redis;
    private final HttpClient http;
    private final Map<String, State> states = new ConcurrentHashMap<>();
    private volatile @Nullable Disposable schedule;

    public FeedService(List<Feed> feeds, Path cacheDir, @Nullable ReactiveStringRedisTemplate redis) {
        this.feeds = List.copyOf(feeds);
        this.cacheDir = cacheDir;
        this.redis = redis;
        this.http = HttpClient.newBuilder()
                .proxy(ProxySelector.getDefault())
                .connectTimeout(Duration.ofSeconds(20))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        for (Feed feed : feeds) {
            states.put(feed.name(), new State(IpSet.empty(), 0, null, null, null));
        }
    }

    /** Loads disk copies now, then checks every feed once a minute in the background. */
    public void start() {
        for (Feed feed : feeds) {
            loadFromDisk(feed);
        }
        schedule = Flux.interval(Duration.ofSeconds(1), Duration.ofMinutes(1))
                .onBackpressureDrop()
                .publishOn(Schedulers.boundedElastic())
                .subscribe(tick -> feeds.forEach(this::refreshQuietly));
    }

    /** Names of enabled feeds that list the address. */
    public List<String> matching(InetAddress address, Set<String> disabled) {
        List<String> names = new ArrayList<>(1);
        for (Feed feed : feeds) {
            if (!disabled.contains(feed.name())) {
                State state = states.get(feed.name());
                if (state != null && state.set().contains(address)) {
                    names.add(feed.name());
                }
            }
        }
        return names;
    }

    public List<Status> status() {
        List<Status> result = new ArrayList<>();
        for (Feed feed : feeds) {
            State s = states.get(feed.name());
            result.add(new Status(feed.name(), s.entries(), str(s.fetchedAt()), s.lastError(), str(s.lastAttempt())));
        }
        return result;
    }

    public List<String> names() {
        return feeds.stream().map(Feed::name).toList();
    }

    private void refreshQuietly(Feed feed) {
        try {
            refresh(feed);
        } catch (RuntimeException e) {
            log.warn("Feed {} refresh failed: {}", feed.name(), e.toString());
        }
    }

    /** Brings one feed up to date, from Redis if another gateway already downloaded it. */
    void refresh(Feed feed) {
        State state = states.get(feed.name());
        Instant now = Instant.now();
        Instant local = state.fetchedAt();
        if (redis != null) {
            try {
                String sharedAt = redis.opsForValue().get(metaKey(feed)).block(REDIS_TIMEOUT);
                Instant shared = sharedAt == null ? null : Instant.ofEpochMilli(Long.parseLong(sharedAt));
                if (shared != null && (local == null || shared.isAfter(local))) {
                    String data = redis.opsForValue().get(dataKey(feed)).block(REDIS_TIMEOUT);
                    if (data != null) {
                        install(feed, data, shared, true);
                        local = shared;
                    }
                }
                if (local != null && Duration.between(local, now).compareTo(feed.refresh()) < 0) {
                    return;
                }
                Boolean locked = redis.opsForValue()
                        .setIfAbsent(lockKey(feed), "1", Duration.ofMinutes(10)).block(REDIS_TIMEOUT);
                if (!Boolean.TRUE.equals(locked)) {
                    return; // another gateway is downloading it
                }
                String data = download(feed);
                if (data != null) {
                    long at = System.currentTimeMillis();
                    redis.opsForValue().set(dataKey(feed), data, Duration.ofDays(7)).block(REDIS_TIMEOUT);
                    redis.opsForValue().set(metaKey(feed), Long.toString(at), Duration.ofDays(7)).block(REDIS_TIMEOUT);
                    install(feed, data, Instant.ofEpochMilli(at), true);
                }
                return;
            } catch (RuntimeException e) {
                log.debug("Feed {}: Redis unavailable ({}), using local schedule", feed.name(), e.toString());
            }
        }
        if (local == null || Duration.between(local, now).compareTo(feed.refresh()) >= 0) {
            String data = download(feed);
            if (data != null) {
                install(feed, data, Instant.now(), true);
            }
        }
    }

    /** Downloads and normalises a feed; on failure records the error and returns null. */
    private @Nullable String download(Feed feed) {
        State old = states.get(feed.name());
        Instant attempt = Instant.now();
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(feed.url()))
                    .timeout(Duration.ofSeconds(60))
                    .header("User-Agent", "zero-trust-gateway-feed-fetcher");
            feed.headers().forEach(request::header);
            HttpResponse<byte[]> response = http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                throw new IOException("HTTP " + response.statusCode());
            }
            if (response.body().length > MAX_FEED_BYTES) {
                throw new IOException("feed larger than " + MAX_FEED_BYTES + " bytes");
            }
            FeedParser.Result parsed = FeedParser.parse(new String(response.body(), StandardCharsets.UTF_8));
            if (parsed.blocks().isEmpty() && old.entries() > 0) {
                throw new IOException("feed came back empty; keeping the previous list");
            }
            log.info("Feed {}: downloaded {} entries ({} invalid, {} skipped as private/too broad)",
                    feed.name(), parsed.blocks().size(), parsed.invalid(), parsed.skipped());
            StringBuilder normalised = new StringBuilder();
            parsed.blocks().forEach(b -> normalised.append(b).append('\n'));
            return normalised.toString();
        } catch (IOException | RuntimeException e) {
            log.warn("Feed {}: download failed: {}", feed.name(), e.getMessage());
            states.put(feed.name(), new State(old.set(), old.entries(), old.fetchedAt(), e.getMessage(), attempt));
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private void install(Feed feed, String data, Instant fetchedAt, boolean saveToDisk) {
        FeedParser.Result parsed = FeedParser.parse(data);
        states.put(feed.name(), new State(IpSet.of(parsed.blocks()), parsed.blocks().size(), fetchedAt, null, Instant.now()));
        if (saveToDisk) {
            try {
                Files.createDirectories(cacheDir);
                Path tmp = cacheDir.resolve(feed.name() + ".tmp");
                Files.writeString(tmp, "# fetched " + fetchedAt.toEpochMilli() + "\n" + data);
                Files.move(tmp, cacheDir.resolve(feed.name() + ".txt"), StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                log.warn("Feed {}: cannot save cache in {}: {}", feed.name(), cacheDir, e.toString());
            }
        }
    }

    private void loadFromDisk(Feed feed) {
        Path file = cacheDir.resolve(feed.name() + ".txt");
        if (!Files.isRegularFile(file)) {
            return;
        }
        try {
            String text = Files.readString(file);
            Instant fetchedAt = Instant.EPOCH;
            if (text.startsWith("# fetched ")) {
                int end = text.indexOf('\n');
                fetchedAt = Instant.ofEpochMilli(Long.parseLong(text.substring(10, end).strip()));
            }
            install(feed, text, fetchedAt, false);
            log.info("Feed {}: loaded {} entries from {}", feed.name(), states.get(feed.name()).entries(), file);
        } catch (IOException | RuntimeException e) {
            log.warn("Feed {}: cannot read cache {}: {}", feed.name(), file, e.toString());
        }
    }

    private static String dataKey(Feed feed) {
        return "waf:feed:" + feed.name() + ":data";
    }

    private static String metaKey(Feed feed) {
        return "waf:feed:" + feed.name() + ":fetched";
    }

    private static String lockKey(Feed feed) {
        return "waf:feed:" + feed.name() + ":lock";
    }

    private static @Nullable String str(@Nullable Instant instant) {
        return instant == null ? null : instant.toString();
    }

    /** Feed definitions in config order, AbuseIPDB's blacklist last. */
    public static List<Feed> definitions(List<Feed> configured, @Nullable Feed abuseIpDb) {
        Map<String, Feed> byName = new LinkedHashMap<>();
        configured.forEach(f -> byName.put(f.name(), f));
        if (abuseIpDb != null) {
            byName.put(abuseIpDb.name(), abuseIpDb);
        }
        return List.copyOf(byName.values());
    }

    @Override
    public void close() {
        Disposable d = schedule;
        if (d != null) {
            d.dispose();
        }
    }
}
