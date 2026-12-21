package com.waf.zerotrustgateway.core.parse;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * A strict {@code multipart/form-data} parser. WAF bypasses often exploit the gap between a lax
 * WAF parser and the backend's parser (missing boundaries, duplicate {@code filename}
 * parameters, odd quoting), so anything ambiguous is reported as
 * {@link ParseFinding.Kind#INVALID_MULTIPART} instead of being guessed at.
 */
final class MultipartParser {

    private MultipartParser() {
    }

    static void parse(byte[] body, @Nullable String contentType, ParseLimits limits, VariableSink sink) {
        String boundary = contentType == null ? null : parameter(contentType, "boundary");
        if (boundary == null || boundary.isEmpty() || boundary.length() > 200) {
            sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "missing or invalid boundary");
            return;
        }
        // ISO-8859-1 maps every byte to one char, so indexes in the string are byte offsets.
        String text = new String(body, StandardCharsets.ISO_8859_1);
        String delimiter = "--" + boundary;
        int position = text.indexOf(delimiter);
        if (position < 0) {
            sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "boundary not found in body");
            return;
        }
        int parts = 0;
        while (true) {
            position += delimiter.length();
            if (text.startsWith("--", position)) {
                return; // closing delimiter
            }
            position = skipLineBreak(text, position);
            if (position < 0) {
                sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "malformed delimiter line");
                return;
            }
            if (++parts > limits.maxMultipartParts()) {
                sink.finding(ParseFinding.Kind.LIMIT_EXCEEDED, "more than " + limits.maxMultipartParts() + " parts");
                return;
            }
            int headerEnd = indexOfBlankLine(text, position);
            if (headerEnd < 0) {
                sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "part headers not terminated");
                return;
            }
            String headers = text.substring(position, headerEnd);
            int contentStart = skipBlankLine(text, headerEnd);
            int next = text.indexOf("\n" + delimiter, contentStart);
            if (next < 0) {
                sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "closing boundary missing");
                return;
            }
            int contentEnd = next > contentStart && text.charAt(next - 1) == '\r' ? next - 1 : next;
            if (!handlePart(headers, body, contentStart, contentEnd, limits, sink)) {
                return;
            }
            position = next + 1;
        }
    }

    private static boolean handlePart(String headers, byte[] body, int start, int end, ParseLimits limits,
            VariableSink sink) {
        String disposition = null;
        for (String line : headers.split("\r?\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).strip().equalsIgnoreCase("Content-Disposition")) {
                if (disposition != null) {
                    sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "duplicate Content-Disposition");
                    return false;
                }
                disposition = line.substring(colon + 1).strip();
            }
        }
        if (disposition == null || !disposition.toLowerCase(Locale.ROOT).startsWith("form-data")) {
            sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "part without form-data Content-Disposition");
            return false;
        }
        Map<String, String> params = new HashMap<>();
        if (!parseParameters(disposition, params)) {
            sink.finding(ParseFinding.Kind.INVALID_MULTIPART, "ambiguous Content-Disposition parameters");
            return false;
        }
        String name = params.getOrDefault("name", "");
        String filename = params.containsKey("filename*") ? decodeExtValue(params.get("filename*")) : params.get("filename");
        if (filename != null) {
            sink.add(VariableCollection.FILES, name, filename);
            int inspected = Math.min(end - start, limits.maxFileContentInspected());
            sink.add(VariableCollection.FILES_CONTENT, name,
                    new String(body, start, Math.max(0, inspected), StandardCharsets.ISO_8859_1));
            sink.add(VariableCollection.ARGS_NAMES, name, name);
            return true;
        }
        return sink.addArg(name, new String(body, start, end - start, StandardCharsets.UTF_8));
    }

    /**
     * Parses {@code ; key=value; key="quoted"} pairs. Returns false on duplicates or broken quoting.
     */
    static boolean parseParameters(String header, Map<String, String> out) {
        int i = header.indexOf(';');
        if (i < 0) {
            return true;
        }
        int length = header.length();
        while (i < length) {
            if (header.charAt(i) == ';' || Character.isWhitespace(header.charAt(i))) {
                i++;
                continue;
            }
            int eq = header.indexOf('=', i);
            if (eq < 0) {
                return false;
            }
            String key = header.substring(i, eq).strip().toLowerCase(Locale.ROOT);
            i = eq + 1;
            String value;
            if (i < length && header.charAt(i) == '"') {
                StringBuilder quoted = new StringBuilder();
                i++;
                boolean closed = false;
                while (i < length) {
                    char c = header.charAt(i);
                    if (c == '\\' && i + 1 < length) {
                        quoted.append(header.charAt(i + 1));
                        i += 2;
                        continue;
                    }
                    if (c == '"') {
                        closed = true;
                        i++;
                        break;
                    }
                    quoted.append(c);
                    i++;
                }
                if (!closed) {
                    return false;
                }
                value = quoted.toString();
            } else {
                int semicolon = header.indexOf(';', i);
                int stop = semicolon < 0 ? length : semicolon;
                value = header.substring(i, stop).strip();
                i = stop;
            }
            if (key.isEmpty() || out.putIfAbsent(key, value) != null) {
                return false;
            }
        }
        return true;
    }

    /** First value of a header parameter such as {@code boundary}, or null. */
    static @Nullable String parameter(String header, String name) {
        Map<String, String> params = new HashMap<>();
        if (!parseParameters(header, params)) {
            return null;
        }
        return params.get(name.toLowerCase(Locale.ROOT));
    }

    /** RFC 5987 {@code UTF-8''na%C3%AFve.txt}. */
    private static String decodeExtValue(String value) {
        int quote = value.indexOf("''");
        String encoded = quote < 0 ? value : value.substring(quote + 2);
        return UrlDecoding.decode(encoded, false);
    }

    private static int skipLineBreak(String text, int position) {
        if (text.startsWith("\r\n", position)) {
            return position + 2;
        }
        if (text.startsWith("\n", position)) {
            return position + 1;
        }
        return -1;
    }

    private static int indexOfBlankLine(String text, int from) {
        int crlf = text.indexOf("\r\n\r\n", from);
        int lf = text.indexOf("\n\n", from);
        if (crlf < 0) {
            return lf;
        }
        if (lf < 0) {
            return crlf;
        }
        return Math.min(crlf, lf);
    }

    private static int skipBlankLine(String text, int position) {
        return text.startsWith("\r\n\r\n", position) ? position + 4 : position + 2;
    }
}
