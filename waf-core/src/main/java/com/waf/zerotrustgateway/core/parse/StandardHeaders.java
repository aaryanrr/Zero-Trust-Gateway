package com.waf.zerotrustgateway.core.parse;

import java.util.Set;

/** Request headers defined by HTTP and browsers. Everything else is the application's own. */
final class StandardHeaders {

    private static final Set<String> NAMES = Set.of(
            "accept", "accept-charset", "accept-encoding", "accept-language", "accept-datetime",
            "access-control-request-method", "access-control-request-headers", "authorization",
            "cache-control", "connection", "content-encoding", "content-length", "content-md5",
            "content-type", "content-language", "content-disposition", "cookie", "date", "dnt", "expect",
            "forwarded", "from", "host", "if-match", "if-modified-since", "if-none-match", "if-range",
            "if-unmodified-since", "keep-alive", "max-forwards", "origin", "pragma", "priority",
            "proxy-authorization", "proxy-connection", "range", "referer", "te", "trailer",
            "transfer-encoding", "upgrade", "upgrade-insecure-requests", "user-agent", "via", "warning",
            "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
            "x-forwarded-prefix", "x-real-ip", "x-request-id", "x-correlation-id", "x-requested-with",
            "x-csrf-token", "x-xsrf-token", "traceparent", "tracestate", "baggage", "x-amzn-trace-id",
            "x-b3-traceid", "x-b3-spanid", "x-b3-parentspanid", "x-b3-sampled", "b3", "purpose",
            "sec-purpose", "service-worker", "save-data", "device-memory", "downlink", "ect", "rtt",
            "viewport-width", "width", "dpr", "early-data", "x-auth-subject", "x-auth-scopes");

    private StandardHeaders() {
    }

    static boolean isStandard(String lowerCaseName) {
        return NAMES.contains(lowerCaseName) || lowerCaseName.startsWith("sec-ch-")
                || lowerCaseName.startsWith("sec-fetch-") || lowerCaseName.startsWith("sec-websocket-")
                || lowerCaseName.startsWith("if-") || lowerCaseName.startsWith("accept-");
    }
}
