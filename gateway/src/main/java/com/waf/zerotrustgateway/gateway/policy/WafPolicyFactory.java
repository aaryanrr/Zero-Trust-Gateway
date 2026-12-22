package com.waf.zerotrustgateway.gateway.policy;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.config.LiveConfig;
import com.waf.zerotrustgateway.core.engine.InspectionOptions;
import com.waf.zerotrustgateway.core.engine.ProtocolValidator;
import com.waf.zerotrustgateway.core.engine.RuleEngine;
import com.waf.zerotrustgateway.core.engine.RuleExclusion;
import com.waf.zerotrustgateway.core.engine.WafInspector;
import com.waf.zerotrustgateway.core.net.CidrBlock;
import com.waf.zerotrustgateway.core.net.IpSet;
import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import com.waf.zerotrustgateway.gateway.config.WafProperties;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;

/**
 * Builds a {@link WafPolicy} from the gateway's {@link WafProperties} and, if the admin panel has
 * published one, its {@link LiveConfig}. Live values win where set. Any invalid setting or rule
 * throws, so a bad push is rejected and the previous policy stays in force.
 */
public final class WafPolicyFactory {

    private WafPolicyFactory() {
    }

    public static WafPolicy build(WafProperties properties) {
        return build(properties, LiveConfig.empty());
    }

    public static WafPolicy build(WafProperties p, LiveConfig live) {
        Set<Integer> disabled = new HashSet<>(p.rules().disabledIds());
        if (live.disabledRuleIds() != null) {
            disabled.addAll(live.disabledRuleIds());
        }
        RuleSet rules = loadRules(p.rules().extraLocations(), live.customRules(), disabled);
        WafInspector inspector = new WafInspector(
                new ProtocolValidator(p.protocol().toPolicy()),
                new RequestParser(ParseLimits.DEFAULTS),
                new RuleEngine(rules));

        List<RuleExclusion> exclusions = new ArrayList<>();
        p.exclusions().forEach(e -> exclusions.add(RuleExclusion.of(e.ruleIds(), e.pathPrefix(), e.targets())));
        if (live.exclusions() != null) {
            for (LiveConfig.Exclusion e : live.exclusions()) {
                if (e.ruleIds() == null || e.ruleIds().isEmpty()) {
                    throw new IllegalArgumentException("Exclusion needs at least one rule id");
                }
                exclusions.add(RuleExclusion.of(e.ruleIds(), e.pathPrefix(), e.targets() == null ? List.of() : e.targets()));
            }
        }

        WafMode mode = or(live.mode(), p.mode());
        int paranoia = or(live.paranoiaLevel(), p.paranoiaLevel());
        int threshold = or(live.anomalyThreshold(), p.anomalyThreshold());
        long maxBody = or(live.maxBodyBytes(), p.maxBodyBytes());
        WafPolicy.RoutePolicy defaults = new WafPolicy.RoutePolicy(mode, options(paranoia, threshold, exclusions), maxBody);

        Map<String, WafPolicy.RoutePolicy> routes = new HashMap<>();
        p.routes().forEach((id, o) -> routes.put(id, new WafPolicy.RoutePolicy(
                or(o.mode(), mode),
                options(or(o.paranoiaLevel(), paranoia), or(o.anomalyThreshold(), threshold), exclusions),
                maxBody)));
        if (live.routes() != null) {
            live.routes().forEach((id, o) -> {
                WafPolicy.RoutePolicy base = routes.getOrDefault(id, defaults);
                routes.put(id, new WafPolicy.RoutePolicy(
                        or(o.mode(), base.mode()),
                        options(or(o.paranoiaLevel(), base.options().paranoiaLevel()),
                                or(o.anomalyThreshold(), base.options().anomalyThreshold()), exclusions),
                        or(o.maxBodyBytes(), base.maxBodyBytes())));
            });
        }

        WafProperties.AutoBan ab = p.autoBan();
        LiveConfig.AutoBan lab = live.autoBan() == null ? new LiveConfig.AutoBan(null, null, null, null, null) : live.autoBan();
        WafPolicy.AutoBanPolicy autoBan = new WafPolicy.AutoBanPolicy(
                or(lab.enabled(), ab.enabled()),
                positive(or(lab.strikeThreshold(), ab.strikeThreshold()), "strike threshold"),
                positive(or(lab.strikeWindowSeconds(), ab.strikeWindowSeconds()), "strike window"),
                positive(or(lab.banSeconds(), ab.banSeconds()), "ban duration"),
                positive(or(lab.maxBanSeconds(), ab.maxBanSeconds()), "max ban duration"));

        WafProperties.RateLimit rl = p.rateLimit();
        WafPolicy.RateLimitPolicy rateLimit = new WafPolicy.RateLimitPolicy(rl.enabled(), rl.ipv6Prefix(), rl.failOpen(),
                live.rateLimits() != null ? live.rateLimits() : rl.rules());
        Set<String> ids = new HashSet<>();
        for (var rule : rateLimit.rules()) {
            if (!ids.add(rule.id())) {
                throw new IllegalArgumentException("Duplicate rate limit id " + rule.id());
            }
        }

        LiveConfig.Geo lg = live.geo() == null ? new LiveConfig.Geo(null, null, null) : live.geo();
        WafPolicy.GeoPolicy geo = new WafPolicy.GeoPolicy(
                countries(or(lg.blockedCountries(), p.geo().blockedCountries())),
                countries(or(lg.allowedCountries(), p.geo().allowedCountries())),
                or(lg.blockedAsns(), p.geo().blockedAsns()));

        LiveConfig.Reputation lr = live.reputation() == null ? new LiveConfig.Reputation(null, null) : live.reputation();
        WafPolicy.ReputationPolicy reputation = new WafPolicy.ReputationPolicy(
                lr.disabledFeeds() == null ? Set.of() : lr.disabledFeeds(),
                or(lr.abuseIpDbMinScore(), p.reputation().abuseipdb().minScore()));

        WafProperties.Bot b = p.bot();
        LiveConfig.Bot lb = live.bot() == null ? new LiveConfig.Bot(null, null, null, null) : live.bot();
        int difficulty = or(lb.challengeDifficulty(), b.challengeDifficulty());
        if (difficulty < 1 || difficulty > 28) {
            throw new IllegalArgumentException("Challenge difficulty must be 1-28 bits");
        }
        WafPolicy.BotPolicy bot = new WafPolicy.BotPolicy(
                paths(or(lb.honeypotPaths(), b.honeypotPaths())),
                paths(or(lb.challengePathPrefixes(), b.challengePathPrefixes())),
                difficulty,
                or(lb.blockEmptyUserAgent(), b.blockEmptyUserAgent()));

        WafProperties.ResponseProtection r = p.response();
        LiveConfig.ResponseProtection lresp = live.response() == null
                ? new LiveConfig.ResponseProtection(null, null, null) : live.response();
        WafPolicy.ResponsePolicy response = new WafPolicy.ResponsePolicy(
                or(lresp.securityHeaders(), r.securityHeaders()),
                or(lresp.removeHeaders(), r.removeHeaders()),
                WafPolicy.DataLeakAction.valueOf(or(lresp.dataLeakAction(), r.dataLeakAction()).toUpperCase(Locale.ROOT)),
                r.inspectMaxBytes());

        return new WafPolicy(live.version(), inspector, defaults, routes,
                accessList(p.ipLists().allow(), live.allowList()),
                accessList(p.ipLists().deny(), live.denyList()),
                rateLimit, autoBan, geo, reputation, bot, response);
    }

    private static AccessList accessList(List<String> fixed, @Nullable List<LiveConfig.IpEntry> live) {
        List<CidrBlock> permanent = new ArrayList<>(fixed.stream().map(CidrBlock::parse).toList());
        List<AccessList.Temporary> temporary = new ArrayList<>();
        if (live != null) {
            for (LiveConfig.IpEntry entry : live) {
                CidrBlock block = CidrBlock.parse(entry.cidr());
                if (entry.expiresAt() == null || entry.expiresAt().isBlank()) {
                    permanent.add(block);
                } else {
                    temporary.add(new AccessList.Temporary(block, Instant.parse(entry.expiresAt())));
                }
            }
        }
        return new AccessList(IpSet.of(permanent), temporary);
    }

    private static Set<String> countries(Set<String> codes) {
        Set<String> upper = codes.stream().map(c -> c.strip().toUpperCase(Locale.ROOT)).collect(Collectors.toSet());
        for (String code : upper) {
            if (!code.matches("[A-Z]{2}")) {
                throw new IllegalArgumentException("Country codes are two letters (ISO 3166): " + code);
            }
        }
        return upper;
    }

    private static List<String> paths(List<String> paths) {
        for (String path : paths) {
            if (!path.startsWith("/")) {
                throw new IllegalArgumentException("Paths must start with '/': " + path);
            }
        }
        return paths;
    }

    private static int positive(int value, String what) {
        if (value < 1) {
            throw new IllegalArgumentException(what + " must be positive");
        }
        return value;
    }

    private static <T> T or(@Nullable T value, T fallback) {
        return value != null ? value : fallback;
    }

    private static InspectionOptions options(int paranoia, int threshold, List<RuleExclusion> exclusions) {
        return new InspectionOptions(paranoia, threshold, exclusions, InspectionOptions.DEFAULT_REGEX_BUDGET);
    }

    static RuleSet loadRules(List<String> extraLocations, @Nullable String customRules, Set<Integer> disabled) {
        RuleSet rules = RuleLoader.loadBuiltIn();
        for (String location : extraLocations) {
            Path path = Path.of(location);
            if (Files.isDirectory(path)) {
                try (Stream<Path> files = Files.list(path)) {
                    for (Path file : files.filter(f -> f.toString().endsWith(".yml") || f.toString().endsWith(".yaml"))
                            .sorted().toList()) {
                        rules = rules.plus(RuleLoader.loadFile(file));
                    }
                } catch (IOException e) {
                    throw new UncheckedIOException("Cannot read rule directory " + path, e);
                }
            } else {
                rules = rules.plus(RuleLoader.loadFile(path));
            }
        }
        if (customRules != null && !customRules.isBlank()) {
            rules = rules.plus(new RuleSet(RuleLoader.parse(customRules, "admin custom rules")));
        }
        if (disabled.isEmpty()) {
            return rules;
        }
        List<Rule> kept = rules.rules().stream().filter(r -> !disabled.contains(r.id())).toList();
        return new RuleSet(kept);
    }
}
