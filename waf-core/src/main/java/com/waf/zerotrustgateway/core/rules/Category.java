package com.waf.zerotrustgateway.core.rules;

import java.util.Locale;

/** Attack family a rule belongs to. Used for reporting and dashboards. */
public enum Category {
    PROTOCOL,
    SCANNER,
    PATH_TRAVERSAL,
    RFI,
    RCE,
    SSRF,
    SQLI,
    NOSQLI,
    LDAPI,
    XSS,
    XXE,
    SSTI,
    JAVA,
    HEADER_INJECTION,
    PROTOTYPE_POLLUTION,
    FILE_UPLOAD,
    /** Allow and deny lists, bans. */
    ACCESS,
    /** IP reputation feeds and AbuseIPDB. */
    REPUTATION,
    RATE_LIMIT,
    GEO,
    /** Bot detection, challenges and honeypots. */
    BOT,
    /** Positive security: JWT and OpenAPI validation. */
    POSITIVE_SECURITY,
    /** Response inspection (data leaks, error pages). */
    RESPONSE,
    /** The WAF could not finish inspecting the request (limits, parse errors). */
    ENGINE;

    public static Category parse(String value) {
        try {
            return valueOf(value.strip().toUpperCase(Locale.ROOT).replace('-', '_'));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("unknown category '" + value + "', expected one of "
                    + java.util.Arrays.toString(values()));
        }
    }
}
