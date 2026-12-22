package com.waf.zerotrustgateway.core.net;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;

class ClientIpResolverTest {

    private static final InetAddress NGINX = ip("10.0.0.5");
    private static final InetAddress ATTACKER = ip("203.0.113.9");

    private final ClientIpResolver resolver =
            new ClientIpResolver(TrustedProxies.of(List.of("10.0.0.0/24", "127.0.0.1")));

    @Test
    void untrustedPeerIsTheClientAndForwardedHeaderIsIgnored() {
        ResolvedClient client = resolver.resolve(ATTACKER, List.of("1.1.1.1"));
        assertThat(client.address()).isEqualTo(ATTACKER);
        assertThat(client.viaTrustedProxy()).isFalse();
    }

    @Test
    void trustedPeerWithoutHeaderIsTheClient() {
        ResolvedClient client = resolver.resolve(NGINX, List.of());
        assertThat(client.address()).isEqualTo(NGINX);
        assertThat(client.viaTrustedProxy()).isFalse();
    }

    @Test
    void takesAddressAppendedByTrustedProxy() {
        ResolvedClient client = resolver.resolve(NGINX, List.of("198.51.100.7"));
        assertThat(client.addressText()).isEqualTo("198.51.100.7");
        assertThat(client.peerAddress()).isEqualTo(NGINX);
        assertThat(client.viaTrustedProxy()).isTrue();
    }

    @Test
    void spoofedLeftEntriesCannotOverrideTheRealClient() {
        // The attacker sent "X-Forwarded-For: 8.8.8.8" and nginx appended their real address.
        ResolvedClient client = resolver.resolve(NGINX, List.of("8.8.8.8, 203.0.113.9"));
        assertThat(client.address()).isEqualTo(ATTACKER);
    }

    @Test
    void skipsChainsOfTrustedProxies() {
        ResolvedClient client = resolver.resolve(NGINX, List.of("198.51.100.7, 10.0.0.9", "127.0.0.1"));
        assertThat(client.addressText()).isEqualTo("198.51.100.7");
    }

    @Test
    void allTrustedHopsGiveLeftMost() {
        ResolvedClient client = resolver.resolve(NGINX, List.of("10.0.0.20, 10.0.0.9"));
        assertThat(client.addressText()).isEqualTo("10.0.0.20");
        assertThat(client.viaTrustedProxy()).isTrue();
    }

    @Test
    void invalidEntryStopsTheWalkAndIsFlagged() {
        ResolvedClient client = resolver.resolve(NGINX, List.of("not-an-ip, 10.0.0.9"));
        assertThat(client.addressText()).isEqualTo("10.0.0.9");
        assertThat(client.forwardedHeaderInvalid()).isTrue();

        ResolvedClient rightMostInvalid = resolver.resolve(NGINX, List.of("1.1.1.1, garbage"));
        assertThat(rightMostInvalid.address()).isEqualTo(NGINX);
        assertThat(rightMostInvalid.forwardedHeaderInvalid()).isTrue();
    }

    @Test
    void emptyEntryIsInvalid() {
        ResolvedClient client = resolver.resolve(NGINX, List.of("1.1.1.1,,"));
        assertThat(client.forwardedHeaderInvalid()).isTrue();
        assertThat(client.address()).isEqualTo(NGINX);
    }

    @Test
    void acceptsPortsAndIpv6() {
        assertThat(resolver.resolve(NGINX, List.of("[2001:db8::7]:5555")).addressText())
                .isEqualTo("2001:db8::7");
        assertThat(resolver.resolve(NGINX, List.of("198.51.100.7:1234")).addressText())
                .isEqualTo("198.51.100.7");
    }

    @Test
    void stopsAfterMaxHops() {
        String trustedChain = String.join(",", Collections.nCopies(100, "10.0.0.1"));
        ResolvedClient client = resolver.resolve(NGINX, List.of("198.51.100.7," + trustedChain));
        // The real client is beyond the hop limit, so the walk ends on a trusted hop.
        assertThat(client.addressText()).isEqualTo("10.0.0.1");
    }

    @Test
    void noTrustedProxiesMeansPeerAlways() {
        var strict = new ClientIpResolver(TrustedProxies.none());
        assertThat(strict.resolve(NGINX, List.of("1.1.1.1")).address()).isEqualTo(NGINX);
    }

    private static InetAddress ip(String literal) {
        return IpAddresses.parse(literal).orElseThrow();
    }
}
