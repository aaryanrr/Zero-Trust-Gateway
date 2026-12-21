package com.waf.zerotrustgateway.gateway.event;

import com.waf.zerotrustgateway.core.event.SecurityEvent;

/** A destination for security events. Must not block or throw: requests never wait on it. */
public interface SecurityEventPublisher {

    void publish(SecurityEvent event, String json);
}
