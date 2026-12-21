package com.waf.zerotrustgateway.core.parse;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;

/** Parses {@code a=1&b=2} (query strings and urlencoded form bodies). */
final class FormParser {

    private FormParser() {
    }

    static void parse(String encoded, VariableSink sink) {
        if (encoded.isEmpty()) {
            return;
        }
        for (String pair : encoded.split("&", -1)) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = UrlDecoding.decode(eq < 0 ? pair : pair.substring(0, eq), true);
            String value = eq < 0 ? "" : UrlDecoding.decode(pair.substring(eq + 1), true);
            if (!sink.addArg(name, value)) {
                return;
            }
        }
    }
}
