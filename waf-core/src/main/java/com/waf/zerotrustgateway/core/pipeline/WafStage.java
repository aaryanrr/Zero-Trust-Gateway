package com.waf.zerotrustgateway.core.pipeline;

/**
 * The fixed order of the gateway's inspection pipeline. Each stage is a gateway filter whose
 * order is {@link #order()}. Lower runs first. Every stage runs before Spring Cloud Gateway's
 * routing and response-writing filters (order {@code -1} and above), and gaps are left so stages
 * can be added without renumbering.
 */
public enum WafStage {
    /** Request id and real client address. Everything later depends on these. */
    CLIENT_IDENTITY(-10_000),
    /** Manual allow and block lists. */
    ACCESS_LISTS(-9_000),
    /** Threat feeds (AbuseIPDB and others), temporary bans, geo and ASN blocking. */
    IP_REPUTATION(-8_000),
    /** Token bucket and sliding window limits in Redis. */
    RATE_LIMIT(-7_000),
    /** Honeypots, missing User-Agent and the proof-of-work browser challenge. */
    BOT(-6_500),
    /** Methods, sizes, smuggling and other protocol checks. */
    PROTOCOL(-6_000),
    /** Host, User-Agent, forwarding and content headers. */
    HEADERS(-5_000),
    /** JWT validation for routes that require it. */
    AUTHENTICATION(-4_500),
    /** Decoding and canonicalisation of everything the client controls. */
    NORMALIZATION(-4_000),
    /** Attack signatures and anomaly scoring. */
    PAYLOAD_INSPECTION(-3_000),
    /** OpenAPI schema validation, JWT and API key checks. */
    POSITIVE_SECURITY(-2_500),
    /** Turns the anomaly score into allow, log, challenge or block, and records the event. */
    DECISION(-2_000),
    /** Security headers, header stripping and data-leak checks on the way back. */
    RESPONSE(-1_500);

    private final int order;

    WafStage(int order) {
        this.order = order;
    }

    public int order() {
        return order;
    }
}
