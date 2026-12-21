package com.waf.zerotrustgateway.core.net;

import java.net.InetAddress;
import java.util.List;

/**
 * Private, loopback and other reserved ranges. Reputation feeds sometimes list them (FireHOL level 1
 * includes all of RFC 1918); blocking them would lock out your own nginx and internal clients, so
 * they are dropped from every feed.
 */
public final class Bogons {

    public static final IpSet SET = IpSet.parse(List.of(
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
            "203.0.113.0/24", "224.0.0.0/3",
            "::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7",
            "fe80::/10", "ff00::/8"));

    private Bogons() {
    }

    public static boolean isBogon(InetAddress address) {
        return SET.contains(address);
    }
}
