package com.waf.zerotrustgateway.core.net;

import java.math.BigInteger;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

/**
 * An immutable set of CIDR blocks with fast lookup: blocks become merged, sorted address ranges
 * searched by binary search, so a 100,000-entry feed costs a few comparisons per request.
 */
public final class IpSet {

    private static final IpSet EMPTY = new IpSet(new long[0], new long[0], new BigInteger[0], new BigInteger[0], 0);

    private final long[] v4Start;
    private final long[] v4End;
    private final BigInteger[] v6Start;
    private final BigInteger[] v6End;
    private final int sourceSize;

    private IpSet(long[] v4Start, long[] v4End, BigInteger[] v6Start, BigInteger[] v6End, int sourceSize) {
        this.v4Start = v4Start;
        this.v4End = v4End;
        this.v6Start = v6Start;
        this.v6End = v6End;
        this.sourceSize = sourceSize;
    }

    public static IpSet empty() {
        return EMPTY;
    }

    public static IpSet of(Collection<CidrBlock> blocks) {
        List<long[]> v4 = new ArrayList<>();
        List<BigInteger[]> v6 = new ArrayList<>();
        for (CidrBlock block : blocks) {
            byte[] network = block.networkBytes();
            if (network.length == 4) {
                long start = new BigInteger(1, network).longValue();
                long size = 1L << (32 - block.prefixLength());
                v4.add(new long[] {start, start + size - 1});
            } else {
                BigInteger start = new BigInteger(1, network);
                BigInteger end = start.add(BigInteger.ONE.shiftLeft(128 - block.prefixLength())).subtract(BigInteger.ONE);
                v6.add(new BigInteger[] {start, end});
            }
        }
        v4.sort(Comparator.comparingLong(r -> r[0]));
        v6.sort(Comparator.comparing(r -> r[0]));
        List<long[]> merged4 = new ArrayList<>();
        for (long[] range : v4) {
            long[] last = merged4.isEmpty() ? null : merged4.get(merged4.size() - 1);
            if (last != null && range[0] <= last[1] + 1) {
                last[1] = Math.max(last[1], range[1]);
            } else {
                merged4.add(range.clone());
            }
        }
        List<BigInteger[]> merged6 = new ArrayList<>();
        for (BigInteger[] range : v6) {
            BigInteger[] last = merged6.isEmpty() ? null : merged6.get(merged6.size() - 1);
            if (last != null && range[0].compareTo(last[1].add(BigInteger.ONE)) <= 0) {
                last[1] = last[1].max(range[1]);
            } else {
                merged6.add(range.clone());
            }
        }
        return new IpSet(
                merged4.stream().mapToLong(r -> r[0]).toArray(),
                merged4.stream().mapToLong(r -> r[1]).toArray(),
                merged6.stream().map(r -> r[0]).toArray(BigInteger[]::new),
                merged6.stream().map(r -> r[1]).toArray(BigInteger[]::new),
                blocks.size());
    }

    public static IpSet parse(Collection<String> cidrs) {
        return of(cidrs.stream().map(CidrBlock::parse).toList());
    }

    public boolean contains(InetAddress address) {
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            long value = new BigInteger(1, bytes).longValue();
            int i = floor(v4Start, value);
            return i >= 0 && value <= v4End[i];
        }
        BigInteger value = new BigInteger(1, bytes);
        int lo = 0;
        int hi = v6Start.length - 1;
        int found = -1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (v6Start[mid].compareTo(value) <= 0) {
                found = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        return found >= 0 && value.compareTo(v6End[found]) <= 0;
    }

    /** True if any address of the block is in this set. */
    public boolean overlaps(CidrBlock block) {
        byte[] network = block.networkBytes();
        if (network.length == 4) {
            long start = new BigInteger(1, network).longValue();
            long end = start + (1L << (32 - block.prefixLength())) - 1;
            int i = floor(v4Start, end);
            return i >= 0 && v4End[i] >= start;
        }
        BigInteger start = new BigInteger(1, network);
        BigInteger end = start.add(BigInteger.ONE.shiftLeft(128 - block.prefixLength())).subtract(BigInteger.ONE);
        for (int i = 0; i < v6Start.length; i++) {
            if (v6Start[i].compareTo(end) <= 0 && v6End[i].compareTo(start) >= 0) {
                return true;
            }
        }
        return false;
    }

    /** Number of blocks the set was built from (before merging). */
    public int size() {
        return sourceSize;
    }

    public boolean isEmpty() {
        return v4Start.length == 0 && v6Start.length == 0;
    }

    private static int floor(long[] starts, long value) {
        int i = Arrays.binarySearch(starts, value);
        return i >= 0 ? i : -i - 2;
    }
}
