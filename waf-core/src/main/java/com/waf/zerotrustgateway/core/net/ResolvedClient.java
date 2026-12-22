package com.waf.zerotrustgateway.core.net;

import java.net.InetAddress;

/**
 * Who the gateway believes sent a request.
 *
 * @param address the client address every later stage (IP lists, rate limits, bans) keys on
 * @param peerAddress the address of the TCP peer that actually connected to the gateway
 * @param viaTrustedProxy true if {@code address} was taken from a forwarded header written by a
 *     trusted proxy
 * @param forwardedHeaderInvalid true if a forwarded header held an entry that is not an IP
 *     literal. This is never produced by a well-behaved proxy, so it is a useful signal.
 */
public record ResolvedClient(
        InetAddress address,
        InetAddress peerAddress,
        boolean viaTrustedProxy,
        boolean forwardedHeaderInvalid) {

    public String addressText() {
        return IpAddresses.toCanonicalString(address);
    }
}
