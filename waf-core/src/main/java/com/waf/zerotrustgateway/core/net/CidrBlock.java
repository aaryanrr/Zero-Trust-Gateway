package com.waf.zerotrustgateway.core.net;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Objects;

/**
 * An IPv4 or IPv6 network such as {@code 10.0.0.0/8} or {@code 2001:db8::/32}. A bare address is a
 * single-host block ({@code /32} or {@code /128}).
 */
public final class CidrBlock {

    private final byte[] network;
    private final int prefixLength;

    private CidrBlock(byte[] network, int prefixLength) {
        this.network = network;
        this.prefixLength = prefixLength;
    }

    /**
     * Parses {@code address[/prefix]}. Host bits are cleared, so {@code 10.1.2.3/8} becomes
     * {@code 10.0.0.0/8}.
     *
     * @throws IllegalArgumentException if the value is not a valid address or CIDR block
     */
    public static CidrBlock parse(String value) {
        Objects.requireNonNull(value, "value");
        String trimmed = value.strip();
        int slash = trimmed.indexOf('/');
        String addressPart = slash < 0 ? trimmed : trimmed.substring(0, slash);
        InetAddress address = IpAddresses.parseStrict(addressPart)
                .orElseThrow(() -> new IllegalArgumentException("Invalid IP address in CIDR: " + value));
        byte[] bytes = address.getAddress();
        int maxPrefix = bytes.length * 8;
        int prefix = maxPrefix;
        if (slash >= 0) {
            String prefixPart = trimmed.substring(slash + 1);
            if (!prefixPart.matches("\\d{1,3}")) {
                throw new IllegalArgumentException("Invalid prefix length in CIDR: " + value);
            }
            prefix = Integer.parseInt(prefixPart);
            if (prefix > maxPrefix) {
                throw new IllegalArgumentException("Prefix length out of range in CIDR: " + value);
            }
        }
        return new CidrBlock(mask(bytes, prefix), prefix);
    }

    /** Returns true if {@code address} lies in this block. IPv4 never matches an IPv6 block. */
    public boolean contains(InetAddress address) {
        byte[] candidate = address.getAddress();
        if (candidate.length != network.length) {
            return false;
        }
        return Arrays.equals(mask(candidate, prefixLength), network);
    }

    /** A copy of the network address bytes (4 or 16). */
    public byte[] networkBytes() {
        return network.clone();
    }

    public int prefixLength() {
        return prefixLength;
    }

    public boolean isIpv6() {
        return network.length == 16;
    }

    private static byte[] mask(byte[] bytes, int prefix) {
        byte[] masked = bytes.clone();
        for (int i = 0; i < masked.length; i++) {
            int bitsInByte = Math.max(0, Math.min(8, prefix - i * 8));
            masked[i] = (byte) (masked[i] & (0xff << (8 - bitsInByte)));
        }
        return masked;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof CidrBlock that
                && prefixLength == that.prefixLength
                && Arrays.equals(network, that.network);
    }

    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(network) + prefixLength;
    }

    @Override
    public String toString() {
        try {
            return IpAddresses.toCanonicalString(InetAddress.getByAddress(network)) + "/" + prefixLength;
        } catch (UnknownHostException e) {
            throw new IllegalStateException("Unreachable: address length is always 4 or 16", e);
        }
    }
}
