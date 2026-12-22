package com.waf.zerotrustgateway.core;

/** How the WAF acts on a request that its rules flag. */
public enum WafMode {
    /** Inspection disabled: traffic is only routed. */
    OFF,
    /** Rules run and events are recorded, but nothing is blocked. Use it to tune new rules. */
    DETECT,
    /** Rules run and flagged requests are blocked. */
    BLOCK
}
