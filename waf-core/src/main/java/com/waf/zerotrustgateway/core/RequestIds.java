package com.waf.zerotrustgateway.core;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** Generates and validates the request ids that link gateway logs, security events and upstreams. */
public final class RequestIds {

    /** Characters allowed in a request id received from a trusted proxy (e.g. nginx $request_id). */
    private static final Pattern VALID = Pattern.compile("^[A-Za-z0-9._:-]{8,128}$");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private RequestIds() {
    }

    /** A new random 128-bit id as 32 lower-case hex characters. */
    public static String generate() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        return HEX.formatHex(bytes);
    }

    /**
     * True if an inbound id is safe to reuse: limited length and charset, so it cannot inject into
     * logs or headers.
     */
    public static boolean isValid(@Nullable String id) {
        return id != null && VALID.matcher(id).matches();
    }
}
