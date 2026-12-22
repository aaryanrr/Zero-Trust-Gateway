package com.waf.zerotrustgateway.core.parse;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;

/** Parses {@code Cookie: a=1; b="2"} headers. */
final class CookieParser {

    private CookieParser() {
    }

    static void parse(String header, VariableSink sink) {
        for (String pair : header.split(";", -1)) {
            String trimmed = pair.strip();
            if (trimmed.isEmpty()) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            String name = (eq < 0 ? trimmed : trimmed.substring(0, eq)).strip();
            String value = eq < 0 ? "" : trimmed.substring(eq + 1).strip();
            if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                value = value.substring(1, value.length() - 1);
            }
            sink.add(VariableCollection.COOKIE_NAMES, name, name);
            sink.add(VariableCollection.COOKIES, name, UrlDecoding.decode(value, false));
        }
    }
}
