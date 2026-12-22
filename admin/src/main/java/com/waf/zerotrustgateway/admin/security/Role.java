package com.waf.zerotrustgateway.admin.security;

/** What a user may do. Each role includes the ones below it. */
public enum Role {
    /** Read dashboards, events, config and rules; use the request tester. */
    VIEWER,
    /** Also change WAF config, IP lists and bans. */
    OPERATOR,
    /** Also manage users and read the audit log. */
    ADMIN;

    public boolean includes(Role other) {
        return ordinal() >= other.ordinal();
    }
}
