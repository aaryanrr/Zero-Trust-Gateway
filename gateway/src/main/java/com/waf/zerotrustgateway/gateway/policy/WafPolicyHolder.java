package com.waf.zerotrustgateway.gateway.policy;

import java.util.concurrent.atomic.AtomicReference;

/** The live {@link WafPolicy}. The admin panel replaces it at runtime from phase 3. */
public final class WafPolicyHolder {

    private final AtomicReference<WafPolicy> current;

    public WafPolicyHolder(WafPolicy initial) {
        this.current = new AtomicReference<>(initial);
    }

    public WafPolicy get() {
        return current.get();
    }

    public void replace(WafPolicy policy) {
        current.set(policy);
    }
}
