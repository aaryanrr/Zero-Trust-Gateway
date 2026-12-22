package com.waf.zerotrustgateway.core.decode;

import java.util.Map;

/**
 * Decodes HTML character references the way browsers do, including the sloppy forms browsers
 * accept and attackers use: a missing ';' ({@code &#60script}), leading zeros
 * ({@code &#0000060;}) and mixed-case hex ({@code &#X3C;}).
 */
public final class HtmlEntities {

    private static final Map<String, String> NAMED = Map.ofEntries(
            Map.entry("lt", "<"), Map.entry("gt", ">"), Map.entry("amp", "&"), Map.entry("quot", "\""),
            Map.entry("apos", "'"), Map.entry("nbsp", "\u00a0"), Map.entry("colon", ":"),
            Map.entry("lpar", "("), Map.entry("rpar", ")"), Map.entry("sol", "/"), Map.entry("bsol", "\\"),
            Map.entry("tab", "\t"), Map.entry("newline", "\n"), Map.entry("semi", ";"), Map.entry("equals", "="),
            Map.entry("lsqb", "["), Map.entry("rsqb", "]"), Map.entry("lcub", "{"), Map.entry("rcub", "}"),
            Map.entry("comma", ","), Map.entry("period", "."), Map.entry("excl", "!"), Map.entry("num", "#"),
            Map.entry("percnt", "%"), Map.entry("plus", "+"), Map.entry("grave", "`"), Map.entry("quest", "?"),
            Map.entry("dollar", "$"), Map.entry("ast", "*"), Map.entry("vert", "|"), Map.entry("lowbar", "_"));

    private static final int MAX_NAME = 8;
    private static final int MAX_DIGITS = 10;

    private HtmlEntities() {
    }

    public static String decode(String value) {
        if (value.indexOf('&') < 0) {
            return value;
        }
        StringBuilder out = new StringBuilder(value.length());
        int length = value.length();
        int i = 0;
        while (i < length) {
            char c = value.charAt(i);
            if (c != '&' || i + 1 >= length) {
                out.append(c);
                i++;
                continue;
            }
            int consumed = value.charAt(i + 1) == '#' ? decodeNumeric(value, i, out) : decodeNamed(value, i, out);
            if (consumed == 0) {
                out.append(c);
                i++;
            } else {
                i += consumed;
            }
        }
        return out.toString();
    }

    /** Returns how many characters were consumed, or 0 if this was not a reference. */
    private static int decodeNumeric(String value, int start, StringBuilder out) {
        int i = start + 2;
        boolean hex = i < value.length() && (value.charAt(i) == 'x' || value.charAt(i) == 'X');
        if (hex) {
            i++;
        }
        int digitsStart = i;
        while (i < value.length() && Character.digit(value.charAt(i), hex ? 16 : 10) >= 0
                && value.charAt(i) < 128) {
            i++;
        }
        if (i == digitsStart) {
            return 0;
        }
        String digits = value.substring(digitsStart, i);
        // Strip leading zeros before the length check so &#00000000060; still decodes.
        String significant = digits.replaceFirst("^0+(?=.)", "");
        int codePoint;
        if (significant.length() > MAX_DIGITS) {
            codePoint = 0xFFFD;
        } else {
            long parsed = Long.parseLong(significant, hex ? 16 : 10);
            codePoint = parsed > Character.MAX_CODE_POINT || parsed == 0 ? 0xFFFD : (int) parsed;
        }
        if (i < value.length() && value.charAt(i) == ';') {
            i++;
        }
        out.appendCodePoint(codePoint);
        return i - start;
    }

    private static int decodeNamed(String value, int start, StringBuilder out) {
        int i = start + 1;
        int limit = Math.min(value.length(), start + 1 + MAX_NAME);
        while (i < limit && Character.isLetter(value.charAt(i))) {
            i++;
        }
        if (i == start + 1) {
            return 0;
        }
        String name = value.substring(start + 1, i).toLowerCase(java.util.Locale.ROOT);
        String replacement = NAMED.get(name);
        if (replacement == null) {
            return 0;
        }
        if (i < value.length() && value.charAt(i) == ';') {
            i++;
        }
        out.append(replacement);
        return i - start;
    }
}
