package com.waf.zerotrustgateway.core.net;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.Inet4Address;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class IpAddressesTest {

    @ParameterizedTest
    @CsvSource({
            "1.2.3.4, 1.2.3.4",
            "' 10.0.0.1 ', 10.0.0.1",
            "1.2.3.4:8080, 1.2.3.4",
            "::1, ::1",
            "[::1], ::1",
            "[2001:db8::1]:443, 2001:db8::1",
            "2001:0DB8:0000:0000:0000:0000:0000:0001, 2001:db8::1",
            "::ffff:192.0.2.1, 192.0.2.1",
            "2001:db8:0:1:0:0:0:1, 2001:db8:0:1::1",
            "1:0:0:2:0:0:0:3, 1:0:0:2::3",
            "1:0:2:3:4:5:6:7, 1:0:2:3:4:5:6:7"
    })
    void parsesAndCanonicalises(String input, String canonical) {
        assertThat(IpAddresses.parse(input)).hasValueSatisfying(
                address -> assertThat(IpAddresses.toCanonicalString(address)).isEqualTo(canonical));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", " ", "localhost", "example.com", "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4",
            "1.2.3.4:99999", "[::1]:70000", "fe80::1%eth0", "unknown", "::g", "1.2.3.4/32", "[1.2.3.4]",
            "aaaa", "<script>"
    })
    void rejectsNonLiterals(String input) {
        assertThat(IpAddresses.parse(input)).isEmpty();
    }

    @Test
    void rejectsNullAndOverlongValues() {
        assertThat(IpAddresses.parse(null)).isEmpty();
        assertThat(IpAddresses.parse("1".repeat(65))).isEmpty();
    }

    @Test
    void mappedIpv6BecomesIpv4() {
        assertThat(IpAddresses.parse("::ffff:10.1.1.1")).get().isInstanceOf(Inet4Address.class);
    }

    @Test
    void strictParsingRejectsPortsAndBrackets() {
        assertThat(IpAddresses.parseStrict("1.2.3.4")).isPresent();
        assertThat(IpAddresses.parseStrict("2001:db8::1")).isPresent();
        assertThat(IpAddresses.parseStrict("1.2.3.4:80")).isEmpty();
        assertThat(IpAddresses.parseStrict("[::1]")).isEmpty();
    }
}
