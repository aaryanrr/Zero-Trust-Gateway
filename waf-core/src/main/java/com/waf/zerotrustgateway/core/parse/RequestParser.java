package com.waf.zerotrustgateway.core.parse;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import com.waf.zerotrustgateway.core.http.Header;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** Turns an {@link HttpRequestData} into the variables that rules inspect. */
public final class RequestParser {

    /** Bodies of these types are not text and are only inspected through {@code BODY_RAW}. */
    private static final Set<String> BINARY_PREFIXES = Set.of(
            "image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf",
            "application/zip", "application/gzip", "application/x-protobuf", "application/protobuf",
            "application/grpc");

    private final ParseLimits limits;

    public RequestParser(ParseLimits limits) {
        this.limits = limits;
    }

    public ParsedRequest parse(HttpRequestData request) {
        VariableSink sink = new VariableSink(limits.maxArgs());

        sink.add(VariableCollection.METHOD, "", request.method());
        sink.add(VariableCollection.REQUEST_URI_RAW, "", request.rawUri());
        sink.add(VariableCollection.PATH, "", UrlDecoding.decode(request.rawPath(), false));

        if (request.rawQuery() != null) {
            sink.add(VariableCollection.QUERY_STRING, "", UrlDecoding.decode(request.rawQuery(), true));
            FormParser.parse(request.rawQuery(), sink);
        }

        for (Header header : request.headers()) {
            String name = header.name().toLowerCase(Locale.ROOT);
            sink.add(VariableCollection.HEADER_NAMES, name, header.name());
            sink.add(VariableCollection.HEADERS, name, header.value());
            if (!StandardHeaders.isStandard(name)) {
                sink.add(VariableCollection.HEADERS_CUSTOM, name, header.value());
            }
            if (name.equals("cookie")) {
                CookieParser.parse(header.value(), sink);
            }
        }

        if (request.body().length > 0) {
            parseBody(request, sink);
        }
        Base64Values.addDecoded(request.rawPath(), sink);
        return new ParsedRequest(request, sink.variables(), sink.findings());
    }

    private void parseBody(HttpRequestData request, VariableSink sink) {
        byte[] body = request.body();
        String text = new String(body, StandardCharsets.UTF_8);
        // Byte-for-byte, so binary signatures (e.g. Java serialization's AC ED 00 05) survive.
        sink.add(VariableCollection.BODY_RAW, "", new String(body, StandardCharsets.ISO_8859_1));

        String mediaType = request.mediaType();
        if (mediaType == null) {
            sink.addArg("body", text);
        } else if (mediaType.equals("application/x-www-form-urlencoded")) {
            // The whole body too, like QUERY_STRING: a payload with a raw "&" is split across fields.
            sink.add(VariableCollection.QUERY_STRING, "body", UrlDecoding.decode(text, true));
            FormParser.parse(text, sink);
        } else if (isJson(mediaType)) {
            JsonBodyParser.parse(body, limits.maxJsonDepth(), sink);
        } else if (mediaType.equals("multipart/form-data")) {
            MultipartParser.parse(body, request.header("Content-Type"), limits, sink);
        } else if (!isBinary(mediaType)) {
            // XML, plain text, GraphQL and anything unknown: inspect the text as one argument.
            sink.addArg("body", text);
        }
    }

    private static boolean isJson(String mediaType) {
        return mediaType.equals("application/json") || mediaType.endsWith("+json");
    }

    private static boolean isBinary(@Nullable String mediaType) {
        if (mediaType == null) {
            return false;
        }
        for (String prefix : BINARY_PREFIXES) {
            if (mediaType.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }
}
