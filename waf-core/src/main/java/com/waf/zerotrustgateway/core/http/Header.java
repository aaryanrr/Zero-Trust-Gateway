package com.waf.zerotrustgateway.core.http;

import java.util.Objects;

/** One request header as received. Repeated headers appear as separate entries, in order. */
public record Header(String name, String value) {

    public Header {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(value, "value");
    }
}
