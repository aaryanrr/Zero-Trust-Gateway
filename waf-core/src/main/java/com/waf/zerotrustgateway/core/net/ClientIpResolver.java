package com.waf.zerotrustgateway.core.net;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Works out the real client address from the TCP peer and the {@code X-Forwarded-For} header.
 *
 * <p>Anyone can send {@code X-Forwarded-For}, so taking its first entry lets an attacker pick any
 * address they like (and dodge bans or get someone else banned). Instead this walks the header
 * from the right, the end written by the closest proxy, and skips hops only while they are
 * trusted proxies. The first untrusted hop is the client.
 *
 * <ul>
 *   <li>Peer not trusted: the peer is the client and the header is ignored.
 *   <li>Peer trusted: walk right to left, skip trusted hops, return the first untrusted one.
 *   <li>Every hop trusted: the left-most hop is the client (internal traffic).
 *   <li>An entry that is not an IP literal stops the walk. The last good hop is the client, and
 *       {@link ResolvedClient#forwardedHeaderInvalid()} is set.
 * </ul>
 */
public final class ClientIpResolver {

    /** Upper bound on hops examined, so a huge header cannot cost unbounded work. */
    public static final int MAX_HOPS = 32;

    private final TrustedProxies trustedProxies;

    public ClientIpResolver(TrustedProxies trustedProxies) {
        this.trustedProxies = Objects.requireNonNull(trustedProxies, "trustedProxies");
    }

    /**
     * @param peerAddress the TCP peer of the connection
     * @param forwardedForValues every {@code X-Forwarded-For} header value, in the order received
     */
    public ResolvedClient resolve(InetAddress peerAddress, List<String> forwardedForValues) {
        Objects.requireNonNull(peerAddress, "peerAddress");
        if (!trustedProxies.isTrusted(peerAddress) || forwardedForValues.isEmpty()) {
            return new ResolvedClient(peerAddress, peerAddress, false, false);
        }

        List<String> hops = splitHops(forwardedForValues);
        InetAddress current = peerAddress;
        boolean viaProxy = false;
        int examined = 0;
        for (int i = hops.size() - 1; i >= 0 && examined < MAX_HOPS; i--, examined++) {
            Optional<InetAddress> hop = IpAddresses.parse(hops.get(i));
            if (hop.isEmpty()) {
                return new ResolvedClient(current, peerAddress, viaProxy, true);
            }
            current = hop.get();
            viaProxy = true;
            if (!trustedProxies.isTrusted(current)) {
                return new ResolvedClient(current, peerAddress, true, false);
            }
        }
        return new ResolvedClient(current, peerAddress, viaProxy, false);
    }

    private static List<String> splitHops(List<String> headerValues) {
        List<String> hops = new ArrayList<>();
        for (String value : headerValues) {
            if (value == null) {
                continue;
            }
            for (String part : value.split(",", -1)) {
                hops.add(part.strip());
            }
        }
        return hops;
    }
}
