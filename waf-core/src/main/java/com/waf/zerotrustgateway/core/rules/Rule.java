package com.waf.zerotrustgateway.core.rules;

import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.transform.Transform;
import java.util.List;
import java.util.Objects;

/**
 * One detection rule.
 *
 * @param id unique number; ranges group categories (see {@code waf-rules/README.md})
 * @param name short human-readable description, shown in events
 * @param paranoia 1 to 4. Rules above the configured paranoia level are skipped. Higher levels
 *     catch more and block more legitimate traffic.
 * @param targets which variables to inspect; negated targets carve out exceptions
 * @param transforms applied in order before {@link #operator()}
 * @param prefilter cheap necessary condition, checked before the operator: for every group, the
 *     lower-cased transformed value must contain at least one of the group's strings. It must
 *     never reject a value the operator would match; {@code PrefilterConsistencyTest} checks that
 *     against the corpus. Empty means always run the operator.
 */
public record Rule(
        int id,
        String name,
        Category category,
        Severity severity,
        int paranoia,
        List<Target> targets,
        List<Transform> transforms,
        Operator operator,
        List<List<String>> prefilter,
        List<String> tags) {

    public Rule {
        Objects.requireNonNull(name, "name");
        targets = List.copyOf(targets);
        transforms = List.copyOf(transforms);
        tags = List.copyOf(tags);
        prefilter = prefilter.stream()
                .map(group -> group.stream().map(p -> p.toLowerCase(java.util.Locale.ROOT)).toList())
                .toList();
        if (prefilter.stream().anyMatch(g -> g.isEmpty() || g.stream().anyMatch(String::isEmpty))) {
            throw new IllegalArgumentException("Rule " + id + ": prefilter groups and strings must be non-empty");
        }
        if (paranoia < 1 || paranoia > 4) {
            throw new IllegalArgumentException("Rule " + id + ": paranoia must be 1-4");
        }
        if (targets.stream().noneMatch(t -> !t.negated())) {
            throw new IllegalArgumentException("Rule " + id + ": needs at least one target");
        }
    }

    /** True if the lower-cased value passes the prefilter (or there is none). */
    public boolean passesPrefilter(String lowerCaseValue) {
        for (List<String> group : prefilter) {
            boolean any = false;
            for (String needle : group) {
                if (lowerCaseValue.contains(needle)) {
                    any = true;
                    break;
                }
            }
            if (!any) {
                return false;
            }
        }
        return true;
    }

    /** True if this rule inspects the variable: some target includes it and none excludes it. */
    public boolean appliesTo(Variable variable) {
        boolean included = false;
        for (Target target : targets) {
            if (target.matches(variable)) {
                if (target.negated()) {
                    return false;
                }
                included = true;
            }
        }
        return included;
    }
}
