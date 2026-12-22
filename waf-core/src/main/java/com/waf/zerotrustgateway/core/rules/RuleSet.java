package com.waf.zerotrustgateway.core.rules;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** An immutable, validated collection of rules. */
public record RuleSet(List<Rule> rules) {

    public RuleSet {
        rules = List.copyOf(rules);
        Set<Integer> ids = new HashSet<>();
        for (Rule rule : rules) {
            if (!ids.add(rule.id())) {
                throw new IllegalArgumentException("Duplicate rule id " + rule.id());
            }
        }
    }

    public RuleSet plus(RuleSet other) {
        List<Rule> combined = new java.util.ArrayList<>(rules);
        combined.addAll(other.rules);
        return new RuleSet(combined);
    }

    public int size() {
        return rules.size();
    }
}
