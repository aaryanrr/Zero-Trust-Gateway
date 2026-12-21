package com.waf.zerotrustgateway.core.net;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;

class IpSetTest {

    private static InetAddress ip(String text) {
        return IpAddresses.parseStrict(text).orElseThrow();
    }

    @Test
    void matchesIpv4AndIpv6Blocks() {
        IpSet set = IpSet.parse(List.of("203.0.113.0/24", "198.51.100.7", "2001:db8:1::/48", "10.0.0.0/8"));
        assertThat(set.contains(ip("203.0.113.255"))).isTrue();
        assertThat(set.contains(ip("203.0.114.0"))).isFalse();
        assertThat(set.contains(ip("198.51.100.7"))).isTrue();
        assertThat(set.contains(ip("198.51.100.8"))).isFalse();
        assertThat(set.contains(ip("10.255.255.255"))).isTrue();
        assertThat(set.contains(ip("2001:db8:1:ffff::1"))).isTrue();
        assertThat(set.contains(ip("2001:db8:2::1"))).isFalse();
        assertThat(set.size()).isEqualTo(4);
    }

    @Test
    void mergesOverlappingAndAdjacentBlocks() {
        IpSet set = IpSet.parse(List.of("192.0.2.0/25", "192.0.2.128/25", "192.0.2.10", "0.0.0.0/32",
                "255.255.255.255/32"));
        assertThat(set.contains(ip("192.0.2.200"))).isTrue();
        assertThat(set.contains(ip("0.0.0.0"))).isTrue();
        assertThat(set.contains(ip("255.255.255.255"))).isTrue();
        assertThat(set.contains(ip("192.0.3.0"))).isFalse();
    }

    @Test
    void emptySetMatchesNothing() {
        assertThat(IpSet.empty().contains(ip("1.1.1.1"))).isFalse();
        assertThat(IpSet.empty().contains(ip("::1"))).isFalse();
    }

    @Test
    void overlapDetection() {
        IpSet set = IpSet.parse(List.of("10.0.0.0/8", "fc00::/7"));
        assertThat(set.overlaps(CidrBlock.parse("0.0.0.0/0"))).isTrue();
        assertThat(set.overlaps(CidrBlock.parse("10.1.2.3"))).isTrue();
        assertThat(set.overlaps(CidrBlock.parse("11.0.0.0/8"))).isFalse();
        assertThat(set.overlaps(CidrBlock.parse("fd00::1"))).isTrue();
    }

    @Test
    void bogonsAndClientKeys() {
        assertThat(Bogons.isBogon(ip("192.168.1.1"))).isTrue();
        assertThat(Bogons.isBogon(ip("::1"))).isTrue();
        assertThat(Bogons.isBogon(ip("8.8.8.8"))).isFalse();
        assertThat(ClientKeys.subject(ip("8.8.8.8"), 64)).isEqualTo("8.8.8.8");
        assertThat(ClientKeys.subject(ip("2001:db8:aa:bb:1:2:3:4"), 64)).isEqualTo("2001:db8:aa:bb::/64");
        assertThat(ClientKeys.subject(ip("2001:db8::1"), 128)).isEqualTo("2001:db8::1");
    }
}
