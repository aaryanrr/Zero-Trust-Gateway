package com.waf.zerotrustgateway.core;

/** Keys for per-request state that pipeline stages share through the exchange attributes. */
public final class WafAttributes {

    private static final String PREFIX = "com.waf.zerotrustgateway.";

    /** The {@code String} request id. */
    public static final String REQUEST_ID = PREFIX + "requestId";
    /** The {@link com.waf.zerotrustgateway.core.net.ResolvedClient}. */
    public static final String CLIENT = PREFIX + "client";

    private WafAttributes() {
    }
}
