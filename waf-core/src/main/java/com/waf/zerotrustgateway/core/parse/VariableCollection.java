package com.waf.zerotrustgateway.core.parse;

/** Where in the request a value came from. Rules select collections as their targets. */
public enum VariableCollection {
    /** The path and query exactly as received, still percent-encoded. One value. */
    REQUEST_URI_RAW,
    /** The path, percent-decoded once. One value. */
    PATH,
    /** The whole query string, percent-decoded once. Catches attacks split across parameters. */
    QUERY_STRING,
    /** Parameter values from the query, form, JSON and multipart fields, plus any unparsed text body. */
    ARGS,
    /** Parameter names, including JSON keys (as a path, e.g. {@code user.roles[0]}). */
    ARGS_NAMES,
    /** Header values; the variable name is the lower-cased header name. */
    HEADERS,
    /** Header names. */
    HEADER_NAMES,
    /**
     * Values of headers that are not standard HTTP headers ({@code X-Custom-Thing} and the like).
     * Applications put their own data there, so the injection rules inspect them like arguments;
     * standard headers have known formats and get their own, narrower rules.
     */
    HEADERS_CUSTOM,
    /** Cookie values, percent-decoded once. */
    COOKIES,
    /** Cookie names. */
    COOKIE_NAMES,
    /** The whole body, byte-for-byte (ISO-8859-1), however it was parsed. */
    BODY_RAW,
    /** Uploaded file names from multipart bodies. */
    FILES,
    /** The start of each uploaded file's content, decoded byte-for-byte (ISO-8859-1). */
    FILES_CONTENT,
    /** The HTTP method. */
    METHOD
}
