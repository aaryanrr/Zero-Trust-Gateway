package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.rules.Target;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Switches rules off where they cause false positives, as narrowly as possible. For example,
 * "rule 150130 does not apply to {@code ARGS:review} under {@code /api/v1/supplements/reviews}".
 *
 * @param ruleIds rules to switch off; empty means every rule (use with care)
 * @param pathPrefix only for paths at or below this one, compared by path segment
 *     ({@code /api/v1/a} covers {@code /api/v1/a/b} but not {@code /api/v1/ab}); null means any path
 * @param targets only for these variables; empty means the whole request
 */
public record RuleExclusion(Set<Integer> ruleIds, @Nullable String pathPrefix, List<Target> targets) {

    public RuleExclusion {
        ruleIds = Set.copyOf(ruleIds);
        targets = List.copyOf(targets);
        if (pathPrefix != null && !pathPrefix.startsWith("/")) {
            throw new IllegalArgumentException("Exclusion path prefix must start with '/': " + pathPrefix);
        }
    }

    public static RuleExclusion of(Set<Integer> ruleIds, @Nullable String pathPrefix, List<String> targets) {
        return new RuleExclusion(ruleIds, pathPrefix, targets.stream().map(Target::parse).toList());
    }

    boolean coversPath(String path) {
        if (pathPrefix == null) {
            return true;
        }
        String prefix = pathPrefix.endsWith("/") && pathPrefix.length() > 1
                ? pathPrefix.substring(0, pathPrefix.length() - 1) : pathPrefix;
        return prefix.equals("/") || path.equals(prefix) || path.startsWith(prefix + "/");
    }

    boolean coversRule(int ruleId) {
        return ruleIds.isEmpty() || ruleIds.contains(ruleId);
    }

    /** True if this exclusion covers the variable (or, with no targets, the whole request). */
    boolean coversVariable(@Nullable Variable variable) {
        if (targets.isEmpty()) {
            return true;
        }
        if (variable == null) {
            return false;
        }
        return targets.stream().anyMatch(t -> t.matches(variable));
    }
}
