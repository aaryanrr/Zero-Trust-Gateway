package com.waf.zerotrustgateway.core.engine;

import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Limits and allowlists for the protocol checks.
 *
 * @param allowedMethods upper-case methods; anything else is rejected
 * @param allowedContentTypes media types allowed for request bodies (lower-case, no parameters)
 * @param allowedCharsets charsets allowed in Content-Type. Exotic ones (UTF-7, IBM037) are a known
 *     WAF bypass, because the WAF and the backend decode the bytes differently.
 * @param allowedHosts Host header values allowed (lower-case, without port); empty allows any
 * @param maxUriLength longest path plus query, in characters
 * @param maxHeaders most request headers
 * @param maxRanges most byte ranges in a Range header
 */
public record ProtocolPolicy(
        Set<String> allowedMethods,
        Set<String> allowedContentTypes,
        Set<String> allowedCharsets,
        Set<String> allowedHosts,
        int maxUriLength,
        int maxHeaders,
        int maxRanges) {

    public static final ProtocolPolicy DEFAULTS = new ProtocolPolicy(
            Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"),
            Set.of("application/json", "application/x-www-form-urlencoded", "multipart/form-data",
                    "text/plain", "application/xml", "text/xml"),
            Set.of("utf-8", "us-ascii", "iso-8859-1"),
            Set.of(),
            4096,
            100,
            5);

    public ProtocolPolicy {
        allowedMethods = upper(allowedMethods);
        allowedContentTypes = lower(allowedContentTypes);
        allowedCharsets = lower(allowedCharsets);
        allowedHosts = lower(allowedHosts);
    }

    private static Set<String> upper(Set<String> values) {
        return values.stream().map(v -> v.strip().toUpperCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }

    private static Set<String> lower(Set<String> values) {
        return values.stream().map(v -> v.strip().toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }
}
