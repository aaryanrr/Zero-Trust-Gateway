package com.waf.zerotrustgateway.core.http;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Framework-neutral snapshot of a request, as the WAF inspects it. The gateway builds one from
 * the Spring exchange; tests build them directly.
 *
 * @param method HTTP method, as sent
 * @param rawPath the path exactly as received, still percent-encoded
 * @param rawQuery the query string exactly as received (without '?'), or null if none
 * @param headers every header in the order received
 * @param body the buffered body (empty array if none)
 * @param routeId the gateway route that matched, or null
 */
public record HttpRequestData(
        String method,
        String rawPath,
        @Nullable String rawQuery,
        List<Header> headers,
        byte[] body,
        @Nullable String routeId) {

    public HttpRequestData {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(rawPath, "rawPath");
        headers = List.copyOf(headers);
        body = body == null ? new byte[0] : body;
    }

    /** First value of a header, case-insensitive, or null. */
    public @Nullable String header(String name) {
        for (Header header : headers) {
            if (header.name().equalsIgnoreCase(name)) {
                return header.value();
            }
        }
        return null;
    }

    /** Every value of a header, case-insensitive. */
    public List<String> headerValues(String name) {
        List<String> values = new ArrayList<>(1);
        for (Header header : headers) {
            if (header.name().equalsIgnoreCase(name)) {
                values.add(header.value());
            }
        }
        return values;
    }

    /** The media type of the body, lower-cased and without parameters, or null. */
    public @Nullable String mediaType() {
        String contentType = header("Content-Type");
        if (contentType == null) {
            return null;
        }
        int semicolon = contentType.indexOf(';');
        String type = (semicolon < 0 ? contentType : contentType.substring(0, semicolon)).strip();
        return type.isEmpty() ? null : type.toLowerCase(Locale.ROOT);
    }

    /** The raw path plus '?' and the raw query, if any. */
    public String rawUri() {
        return rawQuery == null ? rawPath : rawPath + "?" + rawQuery;
    }

    public static Builder builder(String method, String rawPath) {
        return new Builder(method, rawPath);
    }

    /** Convenience builder, mainly for tests. */
    public static final class Builder {
        private final String method;
        private final String rawPath;
        private @Nullable String rawQuery;
        private final List<Header> headers = new ArrayList<>();
        private byte[] body = new byte[0];
        private @Nullable String routeId;

        private Builder(String method, String rawPath) {
            this.method = method;
            this.rawPath = rawPath;
        }

        public Builder query(@Nullable String rawQuery) {
            this.rawQuery = rawQuery;
            return this;
        }

        public Builder header(String name, String value) {
            headers.add(new Header(name, value));
            return this;
        }

        public Builder body(byte[] body) {
            this.body = body;
            return this;
        }

        public Builder body(String contentType, String body) {
            header("Content-Type", contentType);
            this.body = body.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            return this;
        }

        public Builder route(@Nullable String routeId) {
            this.routeId = routeId;
            return this;
        }

        public HttpRequestData build() {
            return new HttpRequestData(method, rawPath, rawQuery, headers, body, routeId);
        }
    }
}
