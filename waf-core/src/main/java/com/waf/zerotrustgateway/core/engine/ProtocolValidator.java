package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.net.IpAddresses;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.jspecify.annotations.Nullable;

/** Checks that do not need the rule engine: methods, sizes, framing, encodings, hosts. */
public final class ProtocolValidator {

    private final ProtocolPolicy policy;

    public ProtocolValidator(ProtocolPolicy policy) {
        this.policy = policy;
    }

    public List<RuleMatch> validate(HttpRequestData request) {
        List<RuleMatch> matches = new ArrayList<>();

        if (!policy.allowedMethods().contains(request.method().toUpperCase(Locale.ROOT))) {
            matches.add(EngineRules.METHOD_NOT_ALLOWED.match("METHOD", request.method()));
        }
        String uri = request.rawUri();
        if (uri.length() > policy.maxUriLength()) {
            matches.add(EngineRules.URI_TOO_LONG.match("REQUEST_URI_RAW", uri.length() + " characters"));
        }
        if (request.headers().size() > policy.maxHeaders()) {
            matches.add(EngineRules.TOO_MANY_HEADERS.match("REQUEST_HEADERS", request.headers().size() + " headers"));
        }
        checkFraming(request, matches);
        checkUri(request, matches);
        checkBodyType(request, matches);
        checkHost(request, matches);
        checkUserAgent(request, matches);
        checkRange(request, matches);
        return matches;
    }

    private void checkFraming(HttpRequestData request, List<RuleMatch> matches) {
        List<String> contentLengths = request.headerValues("Content-Length");
        List<String> transferEncodings = request.headerValues("Transfer-Encoding");
        if (!contentLengths.isEmpty() && !transferEncodings.isEmpty()) {
            matches.add(EngineRules.CONTENT_LENGTH_WITH_TRANSFER_ENCODING.match("REQUEST_HEADERS",
                    "Content-Length: " + contentLengths.get(0) + ", Transfer-Encoding: " + transferEncodings.get(0)));
        }
        if (contentLengths.size() > 1
                || contentLengths.stream().anyMatch(v -> !v.strip().matches("\\d{1,15}"))) {
            matches.add(EngineRules.INVALID_CONTENT_LENGTH.match("HEADERS:content-length", String.join(", ", contentLengths)));
        }
        for (String encoding : transferEncodings) {
            if (!encoding.strip().equalsIgnoreCase("chunked")) {
                matches.add(EngineRules.UNSUPPORTED_TRANSFER_ENCODING.match("HEADERS:transfer-encoding", encoding));
                break;
            }
        }
    }

    private void checkUri(HttpRequestData request, List<RuleMatch> matches) {
        String rawPath = request.rawPath();
        String rawQuery = request.rawQuery() == null ? "" : request.rawQuery();
        if (UrlDecoding.hasInvalidEscape(rawPath) || UrlDecoding.hasInvalidEscape(rawQuery)) {
            matches.add(EngineRules.INVALID_URL_ENCODING.match("REQUEST_URI_RAW", request.rawUri()));
        }
        String path = UrlDecoding.decode(rawPath, false);
        String query = UrlDecoding.decode(rawQuery, true);
        if (path.indexOf('\0') >= 0 || query.indexOf('\0') >= 0
                || request.headers().stream().anyMatch(h -> h.value().indexOf('\0') >= 0)) {
            matches.add(EngineRules.NULL_BYTE.match("REQUEST_URI", request.rawUri()));
        }
        // Only the path: a newline in a query value can be legitimate (a GET form with a
        // textarea). Header injection through the query is rule 180100's job.
        if (containsLineBreak(path)) {
            matches.add(EngineRules.CRLF_IN_PATH.match("PATH", request.rawPath()));
        }
        for (int i = 0; i < rawPath.length(); i++) {
            char c = rawPath.charAt(i);
            if (c <= 0x20 || c >= 0x7f) {
                matches.add(EngineRules.RAW_NON_ASCII_IN_PATH.match("REQUEST_URI_RAW", rawPath));
                break;
            }
        }
    }

    private void checkBodyType(HttpRequestData request, List<RuleMatch> matches) {
        if (request.body().length == 0) {
            return;
        }
        String mediaType = request.mediaType();
        if (mediaType == null) {
            matches.add(EngineRules.BODY_WITHOUT_CONTENT_TYPE.match("REQUEST_HEADERS", request.body().length + " bytes"));
            return;
        }
        if (!contentTypeAllowed(mediaType)) {
            matches.add(EngineRules.CONTENT_TYPE_NOT_ALLOWED.match("HEADERS:content-type", mediaType));
        }
        String charset = charset(request.header("Content-Type"));
        if (charset != null && !policy.allowedCharsets().contains(charset)) {
            matches.add(EngineRules.CHARSET_NOT_ALLOWED.match("HEADERS:content-type", charset));
        }
    }

    private boolean contentTypeAllowed(String mediaType) {
        if (policy.allowedContentTypes().contains(mediaType)) {
            return true;
        }
        if (mediaType.endsWith("+json") && policy.allowedContentTypes().contains("application/json")) {
            return true;
        }
        return mediaType.endsWith("+xml") && policy.allowedContentTypes().contains("application/xml");
    }

    private void checkHost(HttpRequestData request, List<RuleMatch> matches) {
        String hostHeader = request.header("Host");
        if (hostHeader == null || hostHeader.isBlank()) {
            matches.add(EngineRules.HOST_MISSING.match("REQUEST_HEADERS", ""));
            return;
        }
        String host = stripPort(hostHeader.strip().toLowerCase(Locale.ROOT));
        if (!policy.allowedHosts().isEmpty() && !policy.allowedHosts().contains(host)) {
            matches.add(EngineRules.HOST_NOT_ALLOWED.match("HEADERS:host", hostHeader));
        }
        if (IpAddresses.parseStrict(host).isPresent()) {
            matches.add(EngineRules.HOST_IS_IP.match("HEADERS:host", hostHeader));
        }
    }

    private void checkUserAgent(HttpRequestData request, List<RuleMatch> matches) {
        String userAgent = request.header("User-Agent");
        if (userAgent == null) {
            matches.add(EngineRules.USER_AGENT_MISSING.match("REQUEST_HEADERS", ""));
        } else if (userAgent.isBlank()) {
            matches.add(EngineRules.USER_AGENT_EMPTY.match("HEADERS:user-agent", ""));
        }
    }

    private void checkRange(HttpRequestData request, List<RuleMatch> matches) {
        String range = request.header("Range");
        if (range != null && range.chars().filter(c -> c == ',').count() + 1 > policy.maxRanges()) {
            matches.add(EngineRules.TOO_MANY_RANGES.match("HEADERS:range", range));
        }
    }

    private static boolean containsLineBreak(String value) {
        return value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0;
    }

    static String stripPort(String host) {
        if (host.startsWith("[")) {
            int close = host.indexOf(']');
            return close < 0 ? host : host.substring(1, close);
        }
        int colon = host.indexOf(':');
        // More than one colon without brackets: a bare IPv6 literal, not host:port.
        if (colon >= 0 && host.indexOf(':', colon + 1) < 0) {
            return host.substring(0, colon);
        }
        return host;
    }

    static @Nullable String charset(@Nullable String contentType) {
        if (contentType == null) {
            return null;
        }
        for (String part : contentType.split(";")) {
            String trimmed = part.strip();
            if (trimmed.regionMatches(true, 0, "charset=", 0, 8)) {
                String value = trimmed.substring(8).strip();
                if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                    value = value.substring(1, value.length() - 1);
                }
                return value.toLowerCase(Locale.ROOT);
            }
        }
        return null;
    }
}
