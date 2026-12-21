package com.waf.zerotrustgateway.core.net;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * The identity used for rate limits and bans. IPv4 addresses are used as is. An IPv6 client
 * usually controls a whole /64, so counting single addresses would let it rotate through
 * billions; IPv6 addresses are cut to a prefix (64 by default).
 */
public final class ClientKeys {

    private ClientKeys() {
    }

    public static String subject(InetAddress address, int ipv6Prefix) {
        byte[] bytes = address.getAddress();
        if (bytes.length == 4 || ipv6Prefix >= 128) {
            return IpAddresses.toCanonicalString(address);
        }
        for (int bit = ipv6Prefix; bit < 128; bit++) {
            bytes[bit / 8] &= (byte) ~(1 << (7 - bit % 8));
        }
        try {
            return IpAddresses.toCanonicalString(InetAddress.getByAddress(bytes)) + "/" + ipv6Prefix;
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }
}
