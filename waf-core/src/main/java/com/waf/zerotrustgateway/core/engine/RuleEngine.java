package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.parse.ParsedRequest;
import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.rules.InspectionBudgetExceededException;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import com.waf.zerotrustgateway.core.transform.Transform;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs the YAML rules over a parsed request.
 *
 * <p>Each rule fires at most once per variable. Transformed values are cached per variable, so
 * rules sharing a transform chain decode each value only once.
 */
public final class RuleEngine {

    /** Budget multiplier per character, so long values are not unfairly cut short. */
    private static final int BUDGET_PER_CHAR = 64;

    private final RuleSet ruleSet;
    /** Per rule: its transform chain plus a final lowercase, used for the prefilter. */
    private final Map<Integer, List<Transform>> prefilterChains = new HashMap<>();

    public RuleEngine(RuleSet ruleSet) {
        this.ruleSet = ruleSet;
        for (Rule rule : ruleSet.rules()) {
            if (!rule.prefilter().isEmpty()) {
                List<Transform> chain = new ArrayList<>(rule.transforms());
                chain.add(Transform.LOWERCASE);
                prefilterChains.put(rule.id(), List.copyOf(chain));
            }
        }
    }

    public RuleSet ruleSet() {
        return ruleSet;
    }

    public List<RuleMatch> evaluate(ParsedRequest parsed, String normalizedPath, InspectionOptions options) {
        List<RuleExclusion> exclusions = options.exclusions().stream()
                .filter(e -> e.coversPath(normalizedPath))
                .toList();
        List<Variable> variables = parsed.variables();
        List<Map<List<Transform>, String>> caches = new ArrayList<>(variables.size());
        for (int i = 0; i < variables.size(); i++) {
            caches.add(null);
        }

        List<RuleMatch> matches = new ArrayList<>();
        for (Rule rule : ruleSet.rules()) {
            if (rule.paranoia() > options.paranoiaLevel()) {
                continue;
            }
            for (int i = 0; i < variables.size(); i++) {
                Variable variable = variables.get(i);
                if (!rule.appliesTo(variable) || excluded(exclusions, rule.id(), variable)) {
                    continue;
                }
                List<Transform> prefilterChain = prefilterChains.get(rule.id());
                if (prefilterChain != null
                        && !rule.passesPrefilter(transformed(caches, i, variable, prefilterChain))) {
                    continue;
                }
                String value = transformed(caches, i, variable, rule.transforms());
                long budget = Math.max(options.regexBudgetPerValue(), (long) value.length() * BUDGET_PER_CHAR);
                try {
                    String matched = rule.operator().match(value, budget);
                    if (matched != null) {
                        matches.add(new RuleMatch(rule.id(), rule.name(), rule.category(), rule.severity(),
                                variable.key(), matched));
                    }
                } catch (InspectionBudgetExceededException e) {
                    if (!excluded(exclusions, EngineRules.INSPECTION_BUDGET_EXCEEDED.id(), variable)) {
                        matches.add(EngineRules.INSPECTION_BUDGET_EXCEEDED.match(variable.key(),
                                "rule " + rule.id()));
                    }
                }
            }
        }
        return matches;
    }

    private static boolean excluded(List<RuleExclusion> exclusions, int ruleId, Variable variable) {
        for (RuleExclusion exclusion : exclusions) {
            if (exclusion.coversRule(ruleId) && exclusion.coversVariable(variable)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Applies a transform chain, reusing cached prefixes: rules that share a chain's first steps
     * (most start with URL and entity decoding) compute those steps once per value.
     */
    private static String transformed(List<Map<List<Transform>, String>> caches, int index, Variable variable,
            List<Transform> chain) {
        if (chain.isEmpty()) {
            return variable.value();
        }
        Map<List<Transform>, String> cache = caches.get(index);
        if (cache == null) {
            cache = new HashMap<>();
            caches.set(index, cache);
        }
        String value = variable.value();
        for (int k = 1; k <= chain.size(); k++) {
            List<Transform> prefix = chain.subList(0, k);
            String cached = cache.get(prefix);
            if (cached == null) {
                cached = chain.get(k - 1).apply(value);
                cache.put(List.copyOf(prefix), cached);
            }
            value = cached;
        }
        return value;
    }
}
