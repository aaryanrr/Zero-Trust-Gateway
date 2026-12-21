package com.waf.zerotrustgateway.core.parse;

/** A problem found while parsing the request, such as a malformed body. */
public record ParseFinding(Kind kind, String detail) {

    public enum Kind {
        /** The body claims to be JSON but does not parse. */
        INVALID_JSON,
        /** The body claims to be multipart but is malformed. */
        INVALID_MULTIPART,
        /** More values, deeper nesting or more parts than the limits allow. */
        LIMIT_EXCEEDED
    }
}
