package com.waf.zerotrustgateway.core.transform;

import com.waf.zerotrustgateway.core.decode.HtmlEntities;
import com.waf.zerotrustgateway.core.decode.JsDecoding;
import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import java.text.Normalizer;
import java.util.Locale;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * A normalisation step a rule applies to a value before matching. Rules list them in order, for
 * example {@code [urlDecodeUni, htmlEntityDecode, lowercase]}. Values reach rules already
 * percent-decoded once, so {@link #URL_DECODE_UNI} in a chain catches double encoding.
 */
public enum Transform {

    /** Percent-decoding, including {@code %uXXXX}. */
    URL_DECODE_UNI("urlDecodeUni", UrlDecoding::decodeUni),
    /** Percent-decoding until stable, at most three rounds (triple encoding). */
    URL_DECODE_REPEATED("urlDecodeRepeated", v -> UrlDecoding.decodeRepeatedly(v, 3)),
    HTML_ENTITY_DECODE("htmlEntityDecode", HtmlEntities::decode),
    JS_DECODE("jsDecode", JsDecoding::decode),
    /** Unicode NFKC: full-width {@code ＜script＞} becomes {@code <script>}, ligatures expand. */
    UNICODE_NORMALIZE("unicodeNormalize", Transforms::unicodeNormalize),
    LOWERCASE("lowercase", v -> v.toLowerCase(Locale.ROOT)),
    /** Every run of whitespace (including NBSP, vertical tab and form feed) becomes one space. */
    COMPRESS_WHITESPACE("compressWhitespace", Transforms::compressWhitespace),
    REMOVE_WHITESPACE("removeWhitespace", Transforms::removeWhitespace),
    REMOVE_NULLS("removeNulls", v -> v.indexOf('\0') < 0 ? v : v.replace("\0", "")),
    /** C-style comments become one space: {@code UNION/**}{@code /SELECT} becomes "UNION SELECT". */
    REPLACE_COMMENTS("replaceComments", Transforms::replaceComments),
    /** Removes C-style and HTML comments entirely. */
    REMOVE_COMMENTS("removeComments", Transforms::removeComments),
    /** Backslashes become '/', duplicate slashes collapse, and "." and ".." segments resolve. */
    NORMALIZE_PATH("normalizePath", Transforms::normalizePath),
    /**
     * Shell de-obfuscation: removes {@code \ " ' ^}, turns {@code , ;} into spaces, collapses
     * whitespace, drops spaces before '/' and '(' and lower-cases. {@code c^a"t /e't'c} becomes
     * {@code cat/etc}.
     */
    CMD_LINE("cmdLine", Transforms::cmdLine),
    /**
     * Removes shell quoting tricks ({@code \ " ' ^}) and lower-cases, but keeps separators such
     * as {@code ; | &}, so command chaining is still visible: {@code ;c'a't /e"tc/pass\wd}
     * becomes {@code ;cat /etc/passwd}.
     */
    SHELL_UNQUOTE("shellUnquote", Transforms::shellUnquote),
    TRIM("trim", String::strip);

    private static final Map<String, Transform> BY_NAME = Stream.of(values())
            .collect(Collectors.toUnmodifiableMap(t -> t.ruleName.toLowerCase(Locale.ROOT), t -> t));

    private final String ruleName;
    private final UnaryOperator<String> function;

    Transform(String ruleName, UnaryOperator<String> function) {
        this.ruleName = ruleName;
        this.function = function;
    }

    public String apply(String value) {
        return function.apply(value);
    }

    /** The name used in rule files, e.g. {@code urlDecodeUni}. */
    public String ruleName() {
        return ruleName;
    }

    /** Looks up a transform by its rule-file name, case-insensitively. */
    public static Transform fromRuleName(String name) {
        Transform transform = BY_NAME.get(name.toLowerCase(Locale.ROOT));
        if (transform == null) {
            throw new IllegalArgumentException("Unknown transform '" + name + "'. Known: "
                    + Stream.of(values()).map(Transform::ruleName).toList());
        }
        return transform;
    }

    /** Implementations kept out of the enum body for readability. */
    static final class Transforms {

        private static final Pattern INVISIBLE = Pattern.compile("[\\u00AD\\u180E\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\uFEFF]");
        private static final Pattern C_COMMENT = Pattern.compile("/\\*.*?(?:\\*/|$)", Pattern.DOTALL);
        /** MySQL runs the text of "/*!" and "/*!50000" comments: keep it, drop only the markers. */
        private static final Pattern MYSQL_EXECUTABLE_COMMENT = Pattern.compile("/\\*!\\d{0,6}(.*?)(?:\\*/|$)", Pattern.DOTALL);
        /**
         * Closed HTML comments only. "<!-->" and "<!--->" are complete (empty) comments in HTML.
         * An unclosed "<!--" is left alone: removing everything after it would hide the payload
         * that follows, and a later "-->" in the page can close it.
         */
        private static final Pattern HTML_COMMENT = Pattern.compile("<!--(?:-?>|.*?--!?>)", Pattern.DOTALL);

        private Transforms() {
        }

        /** Whitespace as rules see it: Java whitespace plus NBSP, the Unicode spaces and BOM. */
        static boolean isSpace(char c) {
            return Character.isWhitespace(c) || c == '\u00a0' || c == '\u1680' || (c >= '\u2000' && c <= '\u200b')
                    || c == '\u2028' || c == '\u2029' || c == '\u202f' || c == '\u205f' || c == '\u3000' || c == '\ufeff';
        }

        static String compressWhitespace(String value) {
            int length = value.length();
            // Fast path: nothing to do if there is no run of spaces and no non-' ' whitespace.
            boolean change = false;
            for (int i = 0; i < length && !change; i++) {
                char c = value.charAt(i);
                if (isSpace(c) && (c != ' ' || (i + 1 < length && isSpace(value.charAt(i + 1))))) {
                    change = true;
                }
            }
            if (!change) {
                return value;
            }
            StringBuilder out = new StringBuilder(length);
            boolean inSpace = false;
            for (int i = 0; i < length; i++) {
                char c = value.charAt(i);
                if (isSpace(c)) {
                    if (!inSpace) {
                        out.append(' ');
                        inSpace = true;
                    }
                } else {
                    out.append(c);
                    inSpace = false;
                }
            }
            return out.toString();
        }

        static String removeWhitespace(String value) {
            int length = value.length();
            int first = -1;
            for (int i = 0; i < length; i++) {
                if (isSpace(value.charAt(i))) {
                    first = i;
                    break;
                }
            }
            if (first < 0) {
                return value;
            }
            StringBuilder out = new StringBuilder(length);
            out.append(value, 0, first);
            for (int i = first; i < length; i++) {
                char c = value.charAt(i);
                if (!isSpace(c)) {
                    out.append(c);
                }
            }
            return out.toString();
        }

        static String unicodeNormalize(String value) {
            // ASCII is already NFKC; checking first avoids the (slow) normalizer for most values.
            for (int i = 0; i < value.length(); i++) {
                if (value.charAt(i) >= 0x80) {
                    // Invisible characters browsers and parsers skip (BOM, zero-width, soft hyphen,
                    // bidi marks) would otherwise split keywords: "java\uFEFFscript:".
                    return INVISIBLE.matcher(Normalizer.normalize(value, Normalizer.Form.NFKC)).replaceAll("");
                }
            }
            return value;
        }

        static String replaceComments(String value) {
            if (!value.contains("/*")) {
                return value;
            }
            return C_COMMENT.matcher(executableComments(value)).replaceAll(" ");
        }

        static String removeComments(String value) {
            String result = value.contains("/*") ? C_COMMENT.matcher(executableComments(value)).replaceAll("") : value;
            return result.contains("<!--") ? HTML_COMMENT.matcher(result).replaceAll("") : result;
        }

        private static String executableComments(String value) {
            return value.contains("/*!") ? MYSQL_EXECUTABLE_COMMENT.matcher(value).replaceAll(" $1 ") : value;
        }

        static String normalizePath(String value) {
            if (value.indexOf('\\') < 0 && !value.contains("//") && !value.contains("/.") && !value.startsWith(".")) {
                return value;
            }
            String path = value.replace('\\', '/');
            boolean absolute = path.startsWith("/");
            boolean trailingSlash = path.endsWith("/") && path.length() > 1;
            java.util.ArrayDeque<String> segments = new java.util.ArrayDeque<>();
            for (String segment : path.split("/+")) {
                if (segment.isEmpty() || segment.equals(".")) {
                    continue;
                }
                if (segment.equals("..")) {
                    segments.pollLast();
                    continue;
                }
                segments.addLast(segment);
            }
            String joined = String.join("/", segments);
            String result = (absolute ? "/" : "") + joined;
            if (trailingSlash && !joined.isEmpty()) {
                result += "/";
            }
            return result.isEmpty() ? (absolute ? "/" : "") : result;
        }

        static String shellUnquote(String value) {
            StringBuilder out = new StringBuilder(value.length());
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c != '\\' && c != '"' && c != '\'' && c != '^') {
                    out.append(c);
                }
            }
            return out.toString().toLowerCase(Locale.ROOT);
        }

        static String cmdLine(String value) {
            StringBuilder out = new StringBuilder(value.length());
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                switch (c) {
                    case '\\', '"', '\'', '^' -> { }
                    case ',', ';' -> out.append(' ');
                    default -> out.append(c);
                }
            }
            String compressed = compressWhitespace(out.toString());
            if (compressed.indexOf(' ') >= 0) {
                compressed = compressed.replace(" /", "/").replace(" (", "(");
            }
            return compressed.toLowerCase(Locale.ROOT);
        }
    }
}
