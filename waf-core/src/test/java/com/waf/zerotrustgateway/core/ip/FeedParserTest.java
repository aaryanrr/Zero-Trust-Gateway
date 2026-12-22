package com.waf.zerotrustgateway.core.ip;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class FeedParserTest {

    @Test
    void parsesNetsetWithCommentsAndDropsBogons() {
        String text = """
                # FireHOL level 1
                0.0.0.0/8
                10.0.0.0/8
                1.10.16.0/20
                5.188.10.0/23 ; SBL123
                45.143.200.0/22 # comment
                not-an-ip
                1.0.0.0/4
                2a06:5280::/29
                """;
        FeedParser.Result result = FeedParser.parse(text);
        assertThat(result.blocks()).map(Object::toString)
                .containsExactly("1.10.16.0/20", "5.188.10.0/23", "45.143.200.0/22", "2a06:5280::/29");
        assertThat(result.invalid()).isEqualTo(1);
        assertThat(result.skipped()).isEqualTo(3);
    }

    @Test
    void parsesSpamhausJsonLines() {
        String text = """
                {"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
                {"cidr":"2a06:e480::/29","sblid":"SBL303641","rir":"ripencc"}
                {"type":"metadata","timestamp":1700000000,"size":2}
                """;
        assertThat(FeedParser.parse(text).blocks()).map(Object::toString)
                .containsExactly("1.10.16.0/20", "2a06:e480::/29");
    }

    @Test
    void parsesPlainAddressList() {
        assertThat(FeedParser.parse("185.220.101.1\r\n185.220.101.2\r\n").blocks()).hasSize(2);
    }
}
