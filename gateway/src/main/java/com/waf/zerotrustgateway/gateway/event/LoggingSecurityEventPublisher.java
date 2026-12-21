package com.waf.zerotrustgateway.gateway.event;

import com.waf.zerotrustgateway.core.event.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Writes each event as one JSON line to the {@code waf.security} logger, so a log shipper can
 * pick events up without Redis. Route that logger to its own file if you want.
 */
public final class LoggingSecurityEventPublisher implements SecurityEventPublisher {

    private static final Logger log = LoggerFactory.getLogger("waf.security");

    @Override
    public void publish(SecurityEvent event, String json) {
        if (event.action() == SecurityEvent.Action.LOGGED) {
            log.info(json);
        } else {
            log.warn(json);
        }
    }
}
