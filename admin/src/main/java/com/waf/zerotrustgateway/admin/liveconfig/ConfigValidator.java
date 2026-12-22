package com.waf.zerotrustgateway.admin.liveconfig;

import com.waf.zerotrustgateway.core.config.LiveConfig;
import com.waf.zerotrustgateway.core.engine.RuleExclusion;
import com.waf.zerotrustgateway.core.net.CidrBlock;
import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Checks a config before it is published, with messages an operator can act on. The gateways
 * validate again when they apply it, and keep their current policy if anything is wrong.
 */
public final class ConfigValidator {

    private ConfigValidator() {
    }

    /** Throws IllegalArgumentException describing the first problem. */
    public static void validate(LiveConfig c) {
        range(c.paranoiaLevel(), 1, 4, "Paranoia level");
        range(c.anomalyThreshold(), 1, 1000, "Anomaly threshold");
        if (c.maxBodyBytes() != null && (c.maxBodyBytes() < 0 || c.maxBodyBytes() > 100L * 1024 * 1024)) {
            throw new IllegalArgumentException("Max body size must be 0-100 MiB");
        }
        if (c.routes() != null) {
            c.routes().forEach((id, r) -> {
                if (id == null || id.isBlank()) {
                    throw new IllegalArgumentException("Route override without a route id");
                }
                range(r.paranoiaLevel(), 1, 4, "Route " + id + " paranoia level");
                range(r.anomalyThreshold(), 1, 1000, "Route " + id + " anomaly threshold");
            });
        }
        if (c.exclusions() != null) {
            for (LiveConfig.Exclusion e : c.exclusions()) {
                if (e.ruleIds() == null || e.ruleIds().isEmpty()) {
                    throw new IllegalArgumentException("Every exclusion needs at least one rule id");
                }
                RuleExclusion.of(e.ruleIds(), blankToNull(e.pathPrefix()), e.targets() == null ? List.of() : e.targets());
            }
        }
        customRules(c.customRules());
        if (c.rateLimits() != null) {
            Set<String> ids = new HashSet<>();
            for (RateLimitRule rule : c.rateLimits()) {
                if (rule == null) {
                    throw new IllegalArgumentException("Empty rate limit entry");
                }
                if (!ids.add(rule.id())) {
                    throw new IllegalArgumentException("Duplicate rate limit id " + rule.id());
                }
            }
        }
        if (c.autoBan() != null) {
            LiveConfig.AutoBan a = c.autoBan();
            range(a.strikeThreshold(), 1, 100_000, "Strike threshold");
            range(a.strikeWindowSeconds(), 1, 86_400, "Strike window");
            range(a.banSeconds(), 1, 31_536_000, "Ban duration");
            range(a.maxBanSeconds(), 1, 31_536_000, "Maximum ban duration");
        }
        ipEntries(c.allowList(), "Allow list");
        ipEntries(c.denyList(), "Deny list");
        if (c.geo() != null) {
            countries(c.geo().blockedCountries());
            countries(c.geo().allowedCountries());
        }
        if (c.reputation() != null) {
            range(c.reputation().abuseIpDbMinScore(), 0, 100, "AbuseIPDB minimum score");
        }
        if (c.bot() != null) {
            paths(c.bot().honeypotPaths(), "Honeypot path");
            paths(c.bot().challengePathPrefixes(), "Challenge path");
            range(c.bot().challengeDifficulty(), 1, 28, "Challenge difficulty");
        }
        if (c.response() != null && c.response().dataLeakAction() != null
                && !Set.of("OFF", "LOG", "MASK", "BLOCK").contains(c.response().dataLeakAction())) {
            throw new IllegalArgumentException("Data-leak action must be OFF, LOG, MASK or BLOCK");
        }
    }

    /** Parses custom rules and checks their ids do not clash with built-in ones. */
    public static List<Rule> customRules(@Nullable String yaml) {
        if (yaml == null || yaml.isBlank()) {
            return List.of();
        }
        List<Rule> rules = RuleLoader.parse(yaml, "custom rules");
        RuleLoader.loadBuiltIn().plus(new RuleSet(rules));
        return rules;
    }

    private static void ipEntries(@Nullable List<LiveConfig.IpEntry> entries, String what) {
        if (entries == null) {
            return;
        }
        for (LiveConfig.IpEntry entry : entries) {
            if (entry == null || entry.cidr() == null) {
                throw new IllegalArgumentException(what + ": entry without an address");
            }
            try {
                CidrBlock.parse(entry.cidr());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(what + ": " + e.getMessage());
            }
            if (entry.expiresAt() != null && !entry.expiresAt().isBlank()) {
                try {
                    Instant.parse(entry.expiresAt());
                } catch (DateTimeParseException e) {
                    throw new IllegalArgumentException(what + ": expiry must be an ISO-8601 time, e.g. 2030-01-01T00:00:00Z");
                }
            }
        }
    }

    private static void countries(@Nullable Set<String> codes) {
        if (codes != null) {
            for (String code : codes) {
                if (code == null || !code.strip().matches("[A-Za-z]{2}")) {
                    throw new IllegalArgumentException("Country codes are two letters (ISO 3166): " + code);
                }
            }
        }
    }

    private static void paths(@Nullable List<String> paths, String what) {
        if (paths != null) {
            for (String path : paths) {
                if (path == null || !path.startsWith("/")) {
                    throw new IllegalArgumentException(what + " must start with '/': " + path);
                }
            }
        }
    }

    private static void range(@Nullable Number value, long min, long max, String what) {
        if (value != null && (value.longValue() < min || value.longValue() > max)) {
            throw new IllegalArgumentException(what + " must be between " + min + " and " + max);
        }
    }

    private static @Nullable String blankToNull(@Nullable String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
