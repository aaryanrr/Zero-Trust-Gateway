package com.waf.zerotrustgateway.core.engine;

import java.util.List;

/**
 * What the WAF found in one request.
 *
 * @param matches every rule that fired, in evaluation order
 * @param anomalyScore sum of the matches' scores
 * @param threshold the score at which the request counts as an attack
 */
public record InspectionResult(List<RuleMatch> matches, int anomalyScore, int threshold) {

    public static InspectionResult clean(int threshold) {
        return new InspectionResult(List.of(), 0, threshold);
    }

    public InspectionResult {
        matches = List.copyOf(matches);
    }

    public boolean isAttack() {
        return anomalyScore >= threshold;
    }

    public boolean hasMatches() {
        return !matches.isEmpty();
    }

    /** Adds matches found elsewhere (e.g. by the gateway) and recomputes the score. */
    public InspectionResult with(List<RuleMatch> extra) {
        if (extra.isEmpty()) {
            return this;
        }
        List<RuleMatch> combined = new java.util.ArrayList<>(matches);
        combined.addAll(extra);
        return new InspectionResult(combined, combined.stream().mapToInt(RuleMatch::score).sum(), threshold);
    }
}
