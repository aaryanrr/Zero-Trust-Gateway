package com.waf.zerotrustgateway.core.parse;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class Base64ValuesTest {

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void decodesReadableText() {
        assertThat(Base64Values.decode(b64("<script>alert(1)</script>"))).isEqualTo("<script>alert(1)</script>");
        assertThat(Base64Values.decode(Base64.getUrlEncoder().withoutPadding()
                .encodeToString("' OR 1=1 -- ?>>".getBytes(StandardCharsets.UTF_8)))).isEqualTo("' OR 1=1 -- ?>>");
        // "+" turned into a space by form decoding
        String withPlus = b64("<img src=x onerror=alert(document.domain)>");
        assertThat(withPlus).contains("+");
        assertThat(Base64Values.decode(withPlus.replace('+', ' '))).startsWith("<img src=x");
    }

    @Test
    void skipsTokensBinaryAndPlainWords() {
        byte[] random = new byte[32];
        new java.util.Random(7).nextBytes(random);
        assertThat(Base64Values.decode(Base64.getEncoder().encodeToString(random))).isNull();
        assertThat(Base64Values.decode("HelloWorldTesting")).isNull();
        assertThat(Base64Values.decode(b64("justlettersanddigits123"))).isNull();
        assertThat(Base64Values.decode("short")).isNull();
        assertThat(Base64Values.decode("not base64 at all!")).isNull();
    }

    @Test
    void addsDecodedArgsAndCustomHeaders() {
        var request = com.waf.zerotrustgateway.core.http.HttpRequestData.builder("GET", "/api/" + b64("../../etc/passwd"))
                .query("data=" + java.net.URLEncoder.encode(b64("<svg onload=alert(1)>"), StandardCharsets.UTF_8))
                .header("X-Custom-Data", b64("' OR '1'='1"))
                .header("Accept", "text/html")
                .build();
        var parsed = new RequestParser(ParseLimits.DEFAULTS).parse(request);
        assertThat(parsed.variables()).anyMatch(v -> v.collection() == VariableCollection.ARGS
                && v.name().equals("data#base64") && v.value().equals("<svg onload=alert(1)>"));
        assertThat(parsed.variables()).anyMatch(v -> v.name().equals("x-custom-data#base64"));
        assertThat(parsed.variables()).anyMatch(v -> v.name().equals("PATH#base64") && v.value().equals("../../etc/passwd"));
        assertThat(parsed.variables()).anyMatch(v -> v.collection() == VariableCollection.HEADERS_CUSTOM
                && v.name().equals("x-custom-data"));
        assertThat(parsed.variables()).noneMatch(v -> v.collection() == VariableCollection.HEADERS_CUSTOM
                && v.name().equals("accept"));
    }
}
