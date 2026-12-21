package com.waf.zerotrustgateway.core.engine;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.http.HttpRequestData;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ProtocolValidatorTest {

    private final ProtocolValidator validator = new ProtocolValidator(ProtocolPolicy.DEFAULTS);

    @Test
    void cleanRequestPasses() {
        assertThat(ids(base("GET", "/api/v1/x").query("a=1").build())).isEmpty();
        assertThat(ids(base("POST", "/api/v1/x").header("Content-Length", "2")
                .body("application/json; charset=UTF-8", "{}").build())).isEmpty();
        assertThat(ids(base("POST", "/x").body("application/problem+json", "{}").build())).isEmpty();
    }

    @Test
    void methods() {
        assertThat(ids(base("TRACE", "/").build())).containsExactly(100100);
        assertThat(ids(base("get", "/").build())).isEmpty();
    }

    @Test
    void smugglingSignals() {
        assertThat(ids(base("POST", "/").header("Content-Length", "5").header("Transfer-Encoding", "chunked").build()))
                .containsExactly(100130);
        assertThat(ids(base("POST", "/").header("Content-Length", "5").header("Content-Length", "6").build()))
                .containsExactly(100131);
        assertThat(ids(base("POST", "/").header("Content-Length", "5, 6").build())).containsExactly(100131);
        assertThat(ids(base("POST", "/").header("Transfer-Encoding", "chunked, identity").build())).containsExactly(100132);
        assertThat(ids(base("POST", "/").header("Transfer-Encoding", "xchunked").build())).containsExactly(100132);
    }

    @Test
    void uriChecks() {
        assertThat(ids(base("GET", "/a").query("q=100%").build())).containsExactly(100150);
        assertThat(ids(base("GET", "/a%00.jpg").build())).containsExactly(100160);
        assertThat(ids(base("GET", "/a%0d%0aSet-Cookie:a").build())).containsExactly(100161);
        assertThat(ids(base("GET", "/a").query("comment=line1%0d%0aline2").build())).isEmpty();
        assertThat(ids(base("GET", "/caf\u00e9").build())).containsExactly(100170);
        assertThat(ids(base("GET", "/" + "a".repeat(5000)).build())).containsExactly(100110);
    }

    @Test
    void bodyTypes() {
        assertThat(ids(base("POST", "/").body("application/x-java-serialized-object", "x").build())).containsExactly(100180);
        assertThat(ids(base("POST", "/").body("text/plain; charset=utf-7", "+ADw-script").build())).containsExactly(100182);
        assertThat(ids(base("POST", "/").body("text/plain; charset=\"IBM037\"", "x").build())).containsExactly(100182);
        assertThat(ids(base("POST", "/").body("x".getBytes()).build())).containsExactly(100181);
    }

    @Test
    void hosts() {
        assertThat(ids(HttpRequestData.builder("GET", "/").header("User-Agent", "t").build())).containsExactly(100190);
        assertThat(ids(HttpRequestData.builder("GET", "/").header("Host", "10.0.0.1:9090").header("User-Agent", "t").build()))
                .containsExactly(100192);
        assertThat(ids(HttpRequestData.builder("GET", "/").header("Host", "[::1]:9090").header("User-Agent", "t").build()))
                .containsExactly(100192);

        ProtocolPolicy strict = new ProtocolPolicy(ProtocolPolicy.DEFAULTS.allowedMethods(),
                ProtocolPolicy.DEFAULTS.allowedContentTypes(), ProtocolPolicy.DEFAULTS.allowedCharsets(),
                Set.of("shop.example.com"), 4096, 100, 5);
        ProtocolValidator strictValidator = new ProtocolValidator(strict);
        assertThat(strictValidator.validate(base("GET", "/").build())).isEmpty();
        assertThat(strictValidator.validate(HttpRequestData.builder("GET", "/").header("Host", "evil.com")
                .header("User-Agent", "t").build())).extracting(RuleMatch::ruleId).containsExactly(100191);
    }

    @Test
    void userAgentAndRange() {
        assertThat(ids(HttpRequestData.builder("GET", "/").header("Host", "h").build())).containsExactly(100200);
        assertThat(ids(HttpRequestData.builder("GET", "/").header("Host", "h").header("User-Agent", " ").build()))
                .containsExactly(100201);
        assertThat(ids(base("GET", "/").header("Range", "bytes=0-1,2-3,4-5,6-7,8-9,10-11").build())).containsExactly(100210);
    }

    @Test
    void portStripping() {
        assertThat(ProtocolValidator.stripPort("example.com:443")).isEqualTo("example.com");
        assertThat(ProtocolValidator.stripPort("[2001:db8::1]:443")).isEqualTo("2001:db8::1");
        assertThat(ProtocolValidator.stripPort("2001:db8::1")).isEqualTo("2001:db8::1");
    }

    private List<Integer> ids(HttpRequestData request) {
        return validator.validate(request).stream().map(RuleMatch::ruleId).toList();
    }

    private static HttpRequestData.Builder base(String method, String path) {
        return HttpRequestData.builder(method, path).header("Host", "shop.example.com").header("User-Agent", "test");
    }
}
