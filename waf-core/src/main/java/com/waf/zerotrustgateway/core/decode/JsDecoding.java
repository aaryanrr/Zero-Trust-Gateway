package com.waf.zerotrustgateway.core.decode;

/**
 * Decodes JavaScript string escapes: {@code \xHH}, {@code \}{@code uHHHH}, {@code \}{@code u{H..}},
 * octal {@code \OOO} and the single-character escapes. Unknown escapes keep the escaped
 * character, as JavaScript does ({@code \a} is "a").
 */
public final class JsDecoding {

    private JsDecoding() {
    }

    public static String decode(String value) {
        if (value.indexOf('\\') < 0) {
            return value;
        }
        StringBuilder out = new StringBuilder(value.length());
        int length = value.length();
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            if (c != '\\' || i + 1 >= length) {
                out.append(c);
                continue;
            }
            char next = value.charAt(i + 1);
            switch (next) {
                case 'x' -> {
                    if (hexRun(value, i + 2, 2)) {
                        out.append((char) Integer.parseInt(value.substring(i + 2, i + 4), 16));
                        i += 3;
                    } else {
                        out.append(next);
                        i++;
                    }
                }
                case 'u' -> {
                    if (i + 2 < length && value.charAt(i + 2) == '{') {
                        int close = value.indexOf('}', i + 3);
                        if (close > i + 3 && close - (i + 3) <= 6 && hexRun(value, i + 3, close - (i + 3))) {
                            int codePoint = Integer.parseInt(value.substring(i + 3, close), 16);
                            out.appendCodePoint(codePoint <= Character.MAX_CODE_POINT ? codePoint : 0xFFFD);
                            i = close;
                        } else {
                            out.append(next);
                            i++;
                        }
                    } else if (hexRun(value, i + 2, 4)) {
                        out.append((char) Integer.parseInt(value.substring(i + 2, i + 6), 16));
                        i += 5;
                    } else {
                        out.append(next);
                        i++;
                    }
                }
                case 'n' -> { out.append('\n'); i++; }
                case 'r' -> { out.append('\r'); i++; }
                case 't' -> { out.append('\t'); i++; }
                case 'b' -> { out.append('\b'); i++; }
                case 'f' -> { out.append('\f'); i++; }
                case 'v' -> { out.append('\u000b'); i++; }
                default -> {
                    if (next >= '0' && next <= '7') {
                        int end = i + 1;
                        while (end < length && end < i + 4 && value.charAt(end) >= '0' && value.charAt(end) <= '7') {
                            end++;
                        }
                        int code = Integer.parseInt(value.substring(i + 1, end), 8);
                        out.append((char) (code & 0xff));
                        i = end - 1;
                    } else {
                        out.append(next);
                        i++;
                    }
                }
            }
        }
        return out.toString();
    }

    private static boolean hexRun(String value, int start, int count) {
        if (start + count > value.length()) {
            return false;
        }
        for (int i = start; i < start + count; i++) {
            if (!UrlDecoding.isHex(value, i)) {
                return false;
            }
        }
        return true;
    }
}
