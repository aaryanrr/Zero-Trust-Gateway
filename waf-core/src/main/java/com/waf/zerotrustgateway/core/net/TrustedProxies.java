package com.waf.zerotrustgateway.core.net;

import java.net.InetAddress;
import java.util.Collection;
import java.util.List;

/**
 * The set of networks whose {@code X-Forwarded-For} headers the gateway believes: normally only the
 * nginx in front of it. Every other hop is treated as the client.
 */
public final class TrustedProxies {

    private static final TrustedProxies NONE = new TrustedProxies(List.of());

    private final List<CidrBlock> blocks;

    private TrustedProxies(List<CidrBlock> blocks) {
        this.blocks = List.copyOf(blocks);
    }

    /** Trusts no proxy: the TCP peer is always the client. */
    public static TrustedProxies none() {
        return NONE;
    }

    /**
     * @param cidrs addresses or CIDR blocks such as {@code 127.0.0.1} or {@code 10.0.0.0/8}
     * @throws IllegalArgumentException if any entry is invalid
     */
    public static TrustedProxies of(Collection<String> cidrs) {
        return new TrustedProxies(cidrs.stream().map(CidrBlock::parse).toList());
    }

    public boolean isTrusted(InetAddress address) {
        for (CidrBlock block : blocks) {
            if (block.contains(address)) {
                return true;
            }
        }
        return false;
    }

    public List<CidrBlock> blocks() {
        return blocks;
    }
}
