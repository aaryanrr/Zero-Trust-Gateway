package com.waf.zerotrustgateway.core.rules;

/** Thrown when a regex runs too long on one value (catastrophic backtracking or a huge input). */
public final class InspectionBudgetExceededException extends RuntimeException {

    public InspectionBudgetExceededException() {
        super("Regex inspection budget exceeded", null, false, false);
    }
}
