package com.waf.zerotrustgateway.gateway.policy;

import com.waf.zerotrustgateway.core.net.CidrBlock;
import com.waf.zerotrustgateway.core.net.IpSet;
import java.net.InetAddress;
import java.time.Instant;
import java.util.List;

/** Permanent entries in a fast {@link IpSet}, plus a (short) list of entries that expire. */
public record AccessList(IpSet permanent, List<Temporary> temporary) {

    public static final AccessList EMPTY = new AccessList(IpSet.empty(), List.of());

    public AccessList {
        temporary = List.copyOf(temporary);
    }

    public record Temporary(CidrBlock block, Instant expiresAt) {
    }

    public boolean contains(InetAddress address, Instant now) {
        if (permanent.contains(address)) {
            return true;
        }
        for (Temporary entry : temporary) {
            if (now.isBefore(entry.expiresAt()) && entry.block().contains(address)) {
                return true;
            }
        }
        return false;
    }

    public int size() {
        return permanent.size() + temporary.size();
    }
}
