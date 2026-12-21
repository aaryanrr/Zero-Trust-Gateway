package com.waf.zerotrustgateway.core.decode;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Lenient percent-decoding. Unlike {@link java.net.URLDecoder} it never throws: an invalid
 * sequence such as {@code %zz} or a trailing {@code %} is kept as-is, because attackers send
 * malformed encodings on purpose and the WAF must still inspect the rest.
 */
public final class UrlDecoding {

    private UrlDecoding() {
    }

    /** Decodes {@code %XX} sequences (as UTF-8). With {@code plusAsSpace}, '+' becomes ' '. */
    public static String decode(String value, boolean plusAsSpace) {
        if (value.indexOf('%') < 0 && (!plusAsSpace || value.indexOf('+') < 0)) {
            return value;
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(value.length());
        StringBuilder out = new StringBuilder(value.length());
        int length = value.length();
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            if (c == '%' && isHex(value, i + 1) && isHex(value, i + 2)) {
                bytes.write((hexValue(value.charAt(i + 1)) << 4) | hexValue(value.charAt(i + 2)));
                i += 2;
                continue;
            }
            flush(bytes, out);
            out.append(plusAsSpace && c == '+' ? ' ' : c);
        }
        flush(bytes, out);
        return out.toString();
    }

    /**
     * Like {@link #decode(String, boolean)} (without '+' handling) but also decodes the IIS-style
     * {@code %uXXXX} form, which some backends still accept.
     */
    public static String decodeUni(String value) {
        if (value.indexOf('%') < 0) {
            return value;
        }
        StringBuilder expanded = null;
        int length = value.length();
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            if (c == '%' && i + 5 < length && (value.charAt(i + 1) == 'u' || value.charAt(i + 1) == 'U')
                    && isHex(value, i + 2) && isHex(value, i + 3) && isHex(value, i + 4) && isHex(value, i + 5)) {
                if (expanded == null) {
                    expanded = new StringBuilder(length);
                    expanded.append(value, 0, i);
                }
                int code = Integer.parseInt(value.substring(i + 2, i + 6), 16);
                // Re-encode as UTF-8 percent escapes so the second pass decodes everything together.
                for (byte b : String.valueOf((char) code).getBytes(StandardCharsets.UTF_8)) {
                    expanded.append('%').append(Character.forDigit((b >> 4) & 0xf, 16))
                            .append(Character.forDigit(b & 0xf, 16));
                }
                i += 5;
                continue;
            }
            if (expanded != null) {
                expanded.append(c);
            }
        }
        return decode(expanded == null ? value : expanded.toString(), false);
    }

    /** Decodes repeatedly until the value stops changing, at most {@code maxRounds} times. */
    public static String decodeRepeatedly(String value, int maxRounds) {
        String current = value;
        for (int i = 0; i < maxRounds; i++) {
            String next = decodeUni(current);
            if (next.equals(current)) {
                return current;
            }
            current = next;
        }
        return current;
    }

    /** True if the value contains a '%' that does not start a valid {@code %XX} escape. */
    public static boolean hasInvalidEscape(String value) {
        int length = value.length();
        for (int i = 0; i < length; i++) {
            if (value.charAt(i) == '%') {
                if (i + 2 >= length || !isHex(value, i + 1) || !isHex(value, i + 2)) {
                    return true;
                }
                i += 2;
            }
        }
        return false;
    }

    private static void flush(ByteArrayOutputStream bytes, StringBuilder out) {
        if (bytes.size() > 0) {
            out.append(bytes.toString(StandardCharsets.UTF_8));
            bytes.reset();
        }
    }

    static boolean isHex(String value, int index) {
        if (index >= value.length()) {
            return false;
        }
        return Character.digit(value.charAt(index), 16) >= 0 && value.charAt(index) < 128;
    }

    private static int hexValue(char c) {
        return Character.digit(c, 16);
    }
}
