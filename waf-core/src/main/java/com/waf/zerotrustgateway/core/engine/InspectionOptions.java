package com.waf.zerotrustgateway.core.engine;

import java.util.List;

/**
 * Per-request inspection settings.
 *
 * @param paranoiaLevel 1 (fewest false positives) to 4 (strictest)
 * @param anomalyThreshold total score at which a request counts as an attack
 * @param exclusions rule exclusions to honour
 * @param regexBudgetPerValue regex steps allowed per value per rule, scaled up with value length
 */
public record InspectionOptions(int paranoiaLevel, int anomalyThreshold, List<RuleExclusion> exclusions,
        long regexBudgetPerValue) {

    public static final long DEFAULT_REGEX_BUDGET = 200_000;

    public InspectionOptions {
        if (paranoiaLevel < 1 || paranoiaLevel > 4) {
            throw new IllegalArgumentException("paranoiaLevel must be 1-4");
        }
        if (anomalyThreshold < 1) {
            throw new IllegalArgumentException("anomalyThreshold must be positive");
        }
        exclusions = List.copyOf(exclusions);
    }

    public static InspectionOptions defaults() {
        return new InspectionOptions(1, 5, List.of(), DEFAULT_REGEX_BUDGET);
    }
}
