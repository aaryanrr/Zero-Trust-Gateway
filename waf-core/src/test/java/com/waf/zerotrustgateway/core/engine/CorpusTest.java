package com.waf.zerotrustgateway.core.engine;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Runs the built-in rules over a corpus of real attack payloads (all must be detected) and of
 * realistic legitimate traffic (none may reach the threshold), at paranoia level 1.
 *
 * <p>Add a line whenever you find a bypass or a false positive: the corpus is the regression
 * suite for rule tuning.
 */
class CorpusTest {

    private static final String BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

    private static final WafInspector INSPECTOR = new WafInspector(
            new ProtocolValidator(ProtocolPolicy.DEFAULTS),
            new RequestParser(ParseLimits.DEFAULTS),
            new RuleEngine(RuleLoader.loadBuiltIn()));

    @Test
    void everyAttackIsDetected() throws IOException {
        List<String> misses = new ArrayList<>();
        List<String[]> lines = read("corpus/attacks.tsv", 3);
        for (String[] line : lines) {
            String category = line[0];
            InspectionResult result = INSPECTOR.inspect(build(line[1], line[2]), InspectionOptions.defaults());
            if (!result.isAttack()) {
                misses.add(category + " via " + line[1] + ": " + line[2] + "  (score " + result.anomalyScore()
                        + describe(result) + ")");
            }
        }
        assertThat(misses).as("%d of %d attacks not detected", misses.size(), lines.size()).isEmpty();
    }

    @Test
    void benignTrafficPasses() throws IOException {
        List<String> falsePositives = new ArrayList<>();
        List<String[]> lines = read("corpus/benign.tsv", 2);
        for (String[] line : lines) {
            InspectionResult result = INSPECTOR.inspect(build(line[0], line[1]), InspectionOptions.defaults());
            if (result.isAttack()) {
                falsePositives.add(line[0] + ": " + line[1] + "  (score " + result.anomalyScore() + describe(result) + ")");
            }
        }
        assertThat(falsePositives).as("%d of %d benign requests blocked", falsePositives.size(), lines.size()).isEmpty();
    }

    private static String describe(InspectionResult result) {
        if (result.matches().isEmpty()) {
            return "";
        }
        return ", " + result.matches().stream()
                .map(m -> m.ruleId() + "@" + m.target())
                .collect(Collectors.joining(" "));
    }

    /** Builds a request that delivers the payload through the given channel. */
    static HttpRequestData build(String where, String payload) {
        HttpRequestData.Builder builder;
        String userAgent = BROWSER_UA;
        if (where.equals("path")) {
            builder = HttpRequestData.builder("GET", "/api/v1/files/receipts/" + payload);
        } else if (where.equals("q")) {
            builder = HttpRequestData.builder("GET", "/api/v1/supplements").query("search=" + encode(payload));
        } else if (where.equals("q64")) {
            builder = HttpRequestData.builder("GET", "/api/v1/supplements").query("data="
                    + encode(java.util.Base64.getEncoder().encodeToString(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
        } else if (where.equals("formraw")) {
            builder = HttpRequestData.builder("POST", "/api/v1/supplements/reviews");
        } else if (where.equals("qraw")) {
            builder = HttpRequestData.builder("GET", "/api/v1/supplements").query(payload);
        } else if (where.equals("qname")) {
            builder = HttpRequestData.builder("GET", "/api/v1/supplements").query(encode(payload) + "=1");
        } else {
            builder = HttpRequestData.builder("POST", "/api/v1/supplements/reviews");
        }

        switch (where) {
            case "path", "q", "q64", "qraw", "qname" -> { }
            case "formraw" -> builder.body("application/x-www-form-urlencoded", payload);
            case "json" -> builder.body("application/json", "{\"review\":\"" + jsonEscape(payload) + "\"}");
            case "jsonraw" -> builder.body("application/json", payload);
            case "form" -> builder.body("application/x-www-form-urlencoded", "comment=" + encode(payload));
            case "xml" -> builder.body("application/xml", payload);
            case "filename" -> builder.body("multipart/form-data; boundary=XB",
                    // Empty content: the name alone is under test (contents are checked against names separately).
                    multipart("filename=\"" + payload + "\"", ""));
            case "filecontent" -> builder.body("multipart/form-data; boundary=XB",
                    multipart("filename=\"upload.txt\"", payload));
            case "ua" -> userAgent = payload;
            case "referer" -> builder.header("Referer", payload);
            case "cookie" -> builder.header("Cookie", payload);
            default -> {
                if (!where.startsWith("header:")) {
                    throw new IllegalArgumentException("Unknown channel " + where);
                }
                builder.header(where.substring("header:".length()), payload);
            }
        }
        if (where.equals("ua") || where.equals("referer") || where.equals("cookie") || where.startsWith("header:")) {
            // Header channels use a GET so the request carries nothing else.
            HttpRequestData base = builder.build();
            builder = HttpRequestData.builder("GET", "/api/v1/supplements");
            for (var header : base.headers()) {
                builder.header(header.name(), header.value());
            }
        }
        return builder.header("Host", "shop.example.com").header("User-Agent", userAgent)
                .header("Accept", "*/*").build();
    }

    private static String multipart(String fileParam, String content) {
        return "--XB\r\nContent-Disposition: form-data; name=\"upload\"; " + fileParam
                + "\r\nContent-Type: application/octet-stream\r\n\r\n" + content + "\r\n--XB--\r\n";
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String jsonEscape(String value) {
        StringBuilder out = new StringBuilder();
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    static List<String[]> read(String resource, int columns) throws IOException {
        try (InputStream in = CorpusTest.class.getClassLoader().getResourceAsStream(resource)) {
            String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            List<String[]> lines = new ArrayList<>();
            for (String line : text.split("\n")) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\t", columns);
                for (int i = 0; i < parts.length; i++) {
                    parts[i] = parts[i].replace("\\n", "\n").replace("\\r", "\r");
                }
                lines.add(parts);
            }
            return lines;
        }
    }
}
