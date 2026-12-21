package com.waf.zerotrustgateway.core.parse;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.http.HttpRequestData;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class RequestParserTest {

    private final RequestParser parser = new RequestParser(ParseLimits.DEFAULTS);

    @Test
    void queryArgsAreDecodedOnce() {
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("GET", "/api/v1/a%20b")
                .query("search=1%27+or+1%3D1&flag&search=%253C&=x").build());

        assertThat(values(parsed, VariableCollection.ARGS)).containsExactly(
                "search=1' or 1=1", "flag=", "search=%3C", "=x");
        assertThat(values(parsed, VariableCollection.PATH)).containsExactly("=/api/v1/a b");
        assertThat(values(parsed, VariableCollection.QUERY_STRING))
                .containsExactly("=search=1' or 1=1&flag&search=%3C&=x");
        assertThat(values(parsed, VariableCollection.REQUEST_URI_RAW))
                .containsExactly("=/api/v1/a%20b?search=1%27+or+1%3D1&flag&search=%253C&=x");
    }

    @Test
    void headersAndCookies() {
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("GET", "/")
                .header("User-Agent", "curl/8")
                .header("Cookie", "session=abc; theme=\"dark\"; q=%27x; flag")
                .build());

        assertThat(values(parsed, VariableCollection.HEADERS)).contains("user-agent=curl/8");
        assertThat(values(parsed, VariableCollection.COOKIES))
                .containsExactly("session=abc", "theme=dark", "q='x", "flag=");
        assertThat(values(parsed, VariableCollection.COOKIE_NAMES)).hasSize(4);
    }

    @Test
    void formBody() {
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("application/x-www-form-urlencoded; charset=UTF-8", "user=admin&pass=p%40ss+word")
                .build());
        assertThat(values(parsed, VariableCollection.ARGS)).containsExactly("user=admin", "pass=p@ss word");
        assertThat(values(parsed, VariableCollection.BODY_RAW)).hasSize(1);
    }

    @Test
    void jsonBodyIsFlattenedWithPaths() {
        String json = """
                {"review":"great","user":{"name":"Ann","tags":["a",{"deep":true}]},
                 "n":1.5,"none":null,"$ne":"","list":[[1,2],[3]]}""";
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("application/json", json).build());

        assertThat(values(parsed, VariableCollection.ARGS)).containsExactly(
                "review=great", "user.name=Ann", "user.tags[0]=a", "user.tags[1].deep=true",
                "n=1.5", "none=null", "$ne=", "list[0][0]=1", "list[0][1]=2", "list[1][0]=3");
        assertThat(values(parsed, VariableCollection.ARGS_NAMES)).contains(
                "user.name=user.name", "user.tags[1].deep=user.tags[1].deep", "$ne=$ne");
        assertThat(parsed.findings()).isEmpty();
    }

    @Test
    void jsonRootArrayAndScalars() {
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("application/vnd.api+json", "[\"x\",{\"a\":\"y\"}]").build());
        assertThat(values(parsed, VariableCollection.ARGS)).containsExactly("[0]=x", "[1].a=y");
    }

    @Test
    void invalidJsonIsReported() {
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("application/json", "{\"a\": 'single quotes'}").build());
        assertThat(parsed.findings()).extracting(ParseFinding::kind).containsExactly(ParseFinding.Kind.INVALID_JSON);
    }

    @Test
    void deepJsonIsALimitFinding() {
        String deep = "[".repeat(40) + "]".repeat(40);
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("application/json", deep).build());
        assertThat(parsed.findings()).extracting(ParseFinding::kind).containsExactly(ParseFinding.Kind.LIMIT_EXCEEDED);
    }

    @Test
    void argumentLimitIsReportedOnce() {
        RequestParser small = new RequestParser(new ParseLimits(3, 32, 10, 1024));
        ParsedRequest parsed = small.parse(HttpRequestData.builder("GET", "/").query("a=1&b=2&c=3&d=4&e=5").build());
        assertThat(values(parsed, VariableCollection.ARGS)).hasSize(3);
        assertThat(parsed.findings()).extracting(ParseFinding::kind).containsExactly(ParseFinding.Kind.LIMIT_EXCEEDED);
    }

    @Test
    void textBodiesBecomeOneArgument() {
        ParsedRequest xml = parser.parse(HttpRequestData.builder("POST", "/")
                .body("application/xml", "<a>1</a>").build());
        assertThat(values(xml, VariableCollection.ARGS)).containsExactly("body=<a>1</a>");

        ParsedRequest untyped = parser.parse(HttpRequestData.builder("POST", "/")
                .body("x".getBytes(StandardCharsets.UTF_8)).build());
        assertThat(values(untyped, VariableCollection.ARGS)).containsExactly("body=x");

        ParsedRequest binary = parser.parse(HttpRequestData.builder("POST", "/")
                .body("image/png", "\u0089PNG").build());
        assertThat(values(binary, VariableCollection.ARGS)).isEmpty();
        assertThat(values(binary, VariableCollection.BODY_RAW)).hasSize(1);
    }

    @Test
    void multipartFieldsAndFiles() {
        String body = """
                --XyZ\r
                Content-Disposition: form-data; name="comment"\r
                \r
                hello world\r
                --XyZ\r
                Content-Disposition: form-data; name="upload"; filename="shell.php.jpg"\r
                Content-Type: image/jpeg\r
                \r
                <?php system($_GET['c']); ?>\r
                --XyZ--\r
                """;
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("multipart/form-data; boundary=XyZ", body).build());

        assertThat(parsed.findings()).isEmpty();
        assertThat(values(parsed, VariableCollection.ARGS)).containsExactly("comment=hello world");
        assertThat(values(parsed, VariableCollection.FILES)).containsExactly("upload=shell.php.jpg");
        assertThat(values(parsed, VariableCollection.FILES_CONTENT))
                .containsExactly("upload=<?php system($_GET['c']); ?>");
    }

    @Test
    void multipartWithLfOnlyAndQuotedBoundary() {
        String body = "--b\nContent-Disposition: form-data; name=\"a\"\n\n1\n--b--\n";
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("multipart/form-data; boundary=\"b\"", body).build());
        assertThat(parsed.findings()).isEmpty();
        assertThat(values(parsed, VariableCollection.ARGS)).containsExactly("a=1");
    }

    @Test
    void multipartEvasionsAreReported() {
        assertMultipartInvalid("multipart/form-data", "--b\r\n\r\nx\r\n--b--");
        assertMultipartInvalid("multipart/form-data; boundary=b", "no boundary here");
        assertMultipartInvalid("multipart/form-data; boundary=b",
                "--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"x.txt\"; filename=\"x.php\"\r\n\r\n1\r\n--b--");
        assertMultipartInvalid("multipart/form-data; boundary=b",
                "--b\r\nContent-Disposition: form-data; name=\"a\r\n\r\n1\r\n--b--");
        assertMultipartInvalid("multipart/form-data; boundary=b",
                "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nnever closed");
        assertMultipartInvalid("multipart/form-data; boundary=b",
                "--b\r\nContent-Type: text/plain\r\n\r\n1\r\n--b--");
    }

    @Test
    void multipartFilenameStar() {
        String body = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''na%C3%AFve.php\r\n\r\nx\r\n--b--";
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/")
                .body("multipart/form-data; boundary=b", body).build());
        assertThat(values(parsed, VariableCollection.FILES)).containsExactly("f=naïve.php");
    }

    private void assertMultipartInvalid(String contentType, String body) {
        ParsedRequest parsed = parser.parse(HttpRequestData.builder("POST", "/").body(contentType, body).build());
        assertThat(parsed.findings()).as(body).extracting(ParseFinding::kind)
                .containsExactly(ParseFinding.Kind.INVALID_MULTIPART);
    }

    private static List<String> values(ParsedRequest parsed, VariableCollection collection) {
        return parsed.variables().stream()
                .filter(v -> v.collection() == collection)
                .map(v -> v.name() + "=" + v.value())
                .toList();
    }
}
