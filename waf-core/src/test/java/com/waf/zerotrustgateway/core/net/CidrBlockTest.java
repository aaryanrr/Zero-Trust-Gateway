package com.waf.zerotrustgateway.core.net;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.net.InetAddress;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class CidrBlockTest {

    @ParameterizedTest
    @CsvSource({
            "10.0.0.0/8, 10.255.255.255, true",
            "10.0.0.0/8, 11.0.0.0, false",
            "192.168.1.0/24, 192.168.1.77, true",
            "192.168.1.0/24, 192.168.2.1, false",
            "172.16.0.0/12, 172.31.255.255, true",
            "172.16.0.0/12, 172.32.0.0, false",
            "127.0.0.1, 127.0.0.1, true",
            "127.0.0.1, 127.0.0.2, false",
            "0.0.0.0/0, 8.8.8.8, true",
            "2001:db8::/32, 2001:db8:ffff::1, true",
            "2001:db8::/32, 2001:db9::1, false",
            "::1, ::1, true",
            "::/0, 8.8.8.8, false",
            "0.0.0.0/0, ::1, false",
            "10.0.0.0/7, 11.1.1.1, true",
            "10.0.0.0/31, 10.0.0.1, true",
            "10.0.0.0/31, 10.0.0.2, false"
    })
    void matches(String cidr, String address, boolean expected) {
        assertThat(CidrBlock.parse(cidr).contains(IpAddresses.parse(address).orElseThrow()))
                .isEqualTo(expected);
    }

    @Test
    void clearsHostBits() {
        assertThat(CidrBlock.parse("10.1.2.3/8")).hasToString("10.0.0.0/8")
                .isEqualTo(CidrBlock.parse("10.0.0.0/8"));
        assertThat(CidrBlock.parse("2001:db8::1/32")).hasToString("2001:db8::/32");
    }

    @Test
    void bareAddressIsSingleHost() throws Exception {
        CidrBlock block = CidrBlock.parse("192.0.2.5");
        assertThat(block.prefixLength()).isEqualTo(32);
        assertThat(block.contains(InetAddress.getByName("192.0.2.5"))).isTrue();
        assertThat(CidrBlock.parse("::1").prefixLength()).isEqualTo(128);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", "10.0.0.0/33", "::/129", "10.0.0.0/", "10.0.0.0/-1", "10.0.0.0/abc", "host/8",
            "10.0.0.0:80/8", "[::1]/128"
    })
    void rejectsInvalid(String cidr) {
        assertThatIllegalArgumentException().isThrownBy(() -> CidrBlock.parse(cidr));
    }
}
