package com.waf.zerotrustgateway.core;

/** Keys for per-request state that pipeline stages share through the exchange attributes. */
public final class WafAttributes {

    private static final String PREFIX = "com.waf.zerotrustgateway.";

    /** The {@code String} request id. */
    public static final String REQUEST_ID = PREFIX + "requestId";
    /** The {@link com.waf.zerotrustgateway.core.net.ResolvedClient}. */
    public static final String CLIENT = PREFIX + "client";
    /** The {@link com.waf.zerotrustgateway.core.engine.InspectionResult} of the payload stages. */
    public static final String INSPECTION = PREFIX + "inspection";
    /** The {@link WafMode} that applies to this request's route. */
    public static final String MODE = PREFIX + "mode";

    private WafAttributes() {
    }
}
