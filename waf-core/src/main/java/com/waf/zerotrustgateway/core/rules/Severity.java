package com.waf.zerotrustgateway.core.rules;

import java.util.Locale;

/**
 * How serious a match is. Each match adds {@link #score()} to the request's anomaly score; with
 * the default threshold of 5, one CRITICAL match blocks, while lower severities need company.
 */
public enum Severity {
    CRITICAL(5),
    ERROR(4),
    WARNING(3),
    NOTICE(2);

    private final int score;

    Severity(int score) {
        this.score = score;
    }

    public int score() {
        return score;
    }

    public static Severity parse(String value) {
        try {
            return valueOf(value.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("unknown severity '" + value + "', expected one of "
                    + java.util.Arrays.toString(values()));
        }
    }
}
