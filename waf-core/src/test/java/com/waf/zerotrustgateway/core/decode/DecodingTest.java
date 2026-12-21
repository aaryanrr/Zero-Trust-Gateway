package com.waf.zerotrustgateway.core.decode;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class DecodingTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "abc|abc",
            "%3Cscript%3E|<script>",
            "%3cscript%3e|<script>",
            "a+b|a b",
            "100%|100%",
            "%zz%41|%zzA",
            "%|%",
            "%4|%4",
            "%C3%A9t%C3%A9|été",
            "%252e%252e|%2e%2e"
    })
    void urlDecodeIsLenient(String input, String expected) {
        assertThat(UrlDecoding.decode(input, true)).isEqualTo(expected);
    }

    @Test
    void plusIsKeptWithoutFormMode() {
        assertThat(UrlDecoding.decode("a+b", false)).isEqualTo("a+b");
    }

    @Test
    void decodesIisUnicodeEscapes() {
        assertThat(UrlDecoding.decodeUni("%u003cscript%u003E")).isEqualTo("<script>");
        assertThat(UrlDecoding.decodeUni("%u002e%u002e%2f")).isEqualTo("../");
        assertThat(UrlDecoding.decodeUni("%u00")).isEqualTo("%u00");
    }

    @Test
    void repeatedDecodingUnwrapsLayers() {
        assertThat(UrlDecoding.decodeRepeatedly("%25252e%25252e%25252f", 3)).isEqualTo("../");
        assertThat(UrlDecoding.decodeRepeatedly("plain", 3)).isEqualTo("plain");
    }

    @Test
    void detectsInvalidEscapes() {
        assertThat(UrlDecoding.hasInvalidEscape("a%2Fb")).isFalse();
        assertThat(UrlDecoding.hasInvalidEscape("a%2")).isTrue();
        assertThat(UrlDecoding.hasInvalidEscape("a%G1")).isTrue();
        assertThat(UrlDecoding.hasInvalidEscape("%")).isTrue();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "&lt;script&gt;|<script>",
            "&LT;img&GT;|<img>",
            "&#60;svg&#62;|<svg>",
            "&#x3C;svg&#x3e;|<svg>",
            "&#X3C;svg|<svg",
            "&#60svg|<svg",
            "&#0000060;a|<a",
            "java&Tab;script&colon;|java\tscript:",
            "fish &amp; chips|fish & chips",
            "AT&T|AT&T",
            "&unknown;|&unknown;",
            "&#;|&#;",
            "&#99999999999999;|\uFFFD"
    })
    void htmlEntities(String input, String expected) {
        assertThat(HtmlEntities.decode(input)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "\\x3cscript\\x3e|<script>",
            "\\u003cimg|<img",
            "\\u{3c}svg|<svg",
            "\\74script|<script",
            "a\\lert|alert",
            "\\x4|x4",
            "end\\|end\\"
    })
    void jsEscapes(String input, String expected) {
        assertThat(JsDecoding.decode(input)).isEqualTo(expected);
    }
}
