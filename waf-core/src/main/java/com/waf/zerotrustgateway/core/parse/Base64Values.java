package com.waf.zerotrustgateway.core.parse;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Attackers base64-encode payloads to slip them past signature checks, and applications often
 * pass structured data that way. Values that are base64 of readable text (parameters, cookies,
 * custom headers, path segments) get a second, decoded copy as an argument named
 * {@code <name>#base64}, which every argument rule then inspects. Tokens and binary data decode
 * to unreadable bytes and are skipped, so session ids and signatures cost one regex check.
 */
final class Base64Values {

    static final String SUFFIX = "#base64";
    private static final int MIN_LENGTH = 12;
    private static final int MAX_LENGTH = 64 * 1024;
    private static final int MAX_DECODED_PER_REQUEST = 32;
    private static final Pattern STANDARD = Pattern.compile("[A-Za-z0-9+/]+={0,2}");
    private static final Pattern URL_SAFE = Pattern.compile("[A-Za-z0-9_-]+={0,2}");

    private Base64Values() {
    }

    static void addDecoded(String rawPath, VariableSink sink) {
        List<Variable> candidates = new ArrayList<>();
        for (Variable v : sink.variables()) {
            switch (v.collection()) {
                case ARGS, COOKIES, HEADERS_CUSTOM -> candidates.add(v);
                default -> { }
            }
        }
        int decoded = 0;
        for (String segment : rawPath.split("/")) {
            if (segment.length() >= MIN_LENGTH && decoded < MAX_DECODED_PER_REQUEST) {
                String text = decode(UrlDecoding.decode(segment, false));
                if (text != null && sink.addArg("PATH" + SUFFIX, text)) {
                    decoded++;
                }
            }
        }
        for (Variable v : candidates) {
            if (decoded >= MAX_DECODED_PER_REQUEST) {
                return;
            }
            if (v.name().endsWith(SUFFIX)) {
                continue;
            }
            String text = decode(v.value());
            if (text != null && sink.addArgValueOnly(v.name() + SUFFIX, text)) {
                decoded++;
            }
        }
    }

    /** The decoded text, or null if the value is not base64 of readable UTF-8 text. */
    static String decode(String value) {
        if (value.indexOf(' ') >= 0 && value.indexOf('+') < 0) {
            value = value.replace(' ', '+'); // an unescaped "+" became a space in form decoding
        }
        int length = value.length();
        if (length < MIN_LENGTH || length > MAX_LENGTH) {
            return null;
        }
        boolean standard = STANDARD.matcher(value).matches();
        if (!standard && !URL_SAFE.matcher(value).matches()) {
            return null;
        }
        String unpadded = value.replace("=", "");
        if (unpadded.length() % 4 == 1) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = (standard ? Base64.getDecoder() : Base64.getUrlDecoder())
                    .decode(unpadded + "==".substring(0, (4 - unpadded.length() % 4) % 4));
        } catch (IllegalArgumentException e) {
            return null;
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
        int printable = 0;
        boolean symbol = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 0x20 && c != 0x7f || c == '\t' || c == '\n' || c == '\r') {
                printable++;
            }
            if (!Character.isLetterOrDigit(c) && c != ' ') {
                symbol = true;
            }
        }
        // Readable, and not a plain word that merely happens to be valid base64.
        return printable >= text.length() * 0.95 && symbol ? text : null;
    }
}
