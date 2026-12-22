package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.rules.Category;
import com.waf.zerotrustgateway.core.rules.Severity;

/**
 * Rules implemented in code rather than YAML: protocol checks (100xxx) and engine conditions
 * (190xxx). Each constant is a stable rule id that exclusions and dashboards can refer to.
 */
public enum EngineRules {
    METHOD_NOT_ALLOWED(100100, "HTTP method not allowed", Category.PROTOCOL, Severity.CRITICAL, 1),
    URI_TOO_LONG(100110, "Request URI too long", Category.PROTOCOL, Severity.CRITICAL, 1),
    TOO_MANY_HEADERS(100120, "Too many request headers", Category.PROTOCOL, Severity.CRITICAL, 1),
    CONTENT_LENGTH_WITH_TRANSFER_ENCODING(100130,
            "Content-Length and Transfer-Encoding both present (request smuggling)", Category.PROTOCOL, Severity.CRITICAL, 1),
    INVALID_CONTENT_LENGTH(100131, "Invalid or repeated Content-Length", Category.PROTOCOL, Severity.CRITICAL, 1),
    UNSUPPORTED_TRANSFER_ENCODING(100132, "Transfer-Encoding other than chunked", Category.PROTOCOL, Severity.CRITICAL, 1),
    BODY_TOO_LARGE(100140, "Request body too large", Category.PROTOCOL, Severity.CRITICAL, 1),
    INVALID_URL_ENCODING(100150, "Invalid percent-encoding in URI", Category.PROTOCOL, Severity.WARNING, 1),
    NULL_BYTE(100160, "Null byte in request", Category.PROTOCOL, Severity.CRITICAL, 1),
    CRLF_IN_PATH(100161, "CR or LF in path", Category.PROTOCOL, Severity.CRITICAL, 1),
    RAW_NON_ASCII_IN_PATH(100170, "Unencoded control or non-ASCII character in path", Category.PROTOCOL, Severity.WARNING, 1),
    CONTENT_TYPE_NOT_ALLOWED(100180, "Request body content type not allowed", Category.PROTOCOL, Severity.CRITICAL, 1),
    BODY_WITHOUT_CONTENT_TYPE(100181, "Request body without Content-Type", Category.PROTOCOL, Severity.NOTICE, 1),
    CHARSET_NOT_ALLOWED(100182, "Request charset not allowed", Category.PROTOCOL, Severity.CRITICAL, 1),
    HOST_MISSING(100190, "Host header missing", Category.PROTOCOL, Severity.WARNING, 1),
    HOST_NOT_ALLOWED(100191, "Host not allowed", Category.PROTOCOL, Severity.CRITICAL, 1),
    HOST_IS_IP(100192, "Host header is a numeric IP address", Category.PROTOCOL, Severity.NOTICE, 2),
    USER_AGENT_MISSING(100200, "User-Agent header missing", Category.PROTOCOL, Severity.NOTICE, 2),
    USER_AGENT_EMPTY(100201, "User-Agent header empty", Category.PROTOCOL, Severity.NOTICE, 1),
    TOO_MANY_RANGES(100210, "Too many byte ranges in Range header", Category.PROTOCOL, Severity.WARNING, 1),

    IP_DENY_LIST(200100, "Client IP on deny list", Category.ACCESS, Severity.CRITICAL, 1),
    IP_BANNED(200110, "Client IP temporarily banned", Category.ACCESS, Severity.CRITICAL, 1),
    IP_REPUTATION_FEED(200120, "Client IP on a reputation blocklist", Category.REPUTATION, Severity.CRITICAL, 1),
    IP_ABUSEIPDB(200121, "Client IP reported to AbuseIPDB", Category.REPUTATION, Severity.CRITICAL, 1),
    GEO_COUNTRY_BLOCKED(200130, "Client country blocked", Category.GEO, Severity.CRITICAL, 1),
    GEO_ASN_BLOCKED(200131, "Client network (ASN) blocked", Category.GEO, Severity.CRITICAL, 1),
    RATE_LIMIT_EXCEEDED(200140, "Rate limit exceeded", Category.RATE_LIMIT, Severity.CRITICAL, 1),
    HONEYPOT(200150, "Honeypot path requested", Category.BOT, Severity.CRITICAL, 1),
    BOT_CHALLENGE_FAILED(200160, "Bot challenge required", Category.BOT, Severity.WARNING, 1),
    BOT_EMPTY_USER_AGENT(200161, "Request without User-Agent", Category.BOT, Severity.CRITICAL, 1),
    JWT_INVALID(200170, "Missing or invalid JWT", Category.POSITIVE_SECURITY, Severity.CRITICAL, 1),
    OPENAPI_VIOLATION(200180, "Request does not match the API specification", Category.POSITIVE_SECURITY, Severity.CRITICAL, 1),
    FILE_TYPE_MISMATCH(200190, "Uploaded file content does not match its type", Category.FILE_UPLOAD, Severity.CRITICAL, 1),
    RESPONSE_DATA_LEAK(200200, "Sensitive data in response", Category.RESPONSE, Severity.CRITICAL, 1),

    INSPECTION_BUDGET_EXCEEDED(190100, "Inspection budget exceeded (possible ReDoS)", Category.ENGINE, Severity.CRITICAL, 1),
    INVALID_JSON(190110, "Malformed JSON body", Category.ENGINE, Severity.CRITICAL, 1),
    PARSE_LIMIT_EXCEEDED(190120, "Request exceeds parsing limits", Category.ENGINE, Severity.CRITICAL, 1),
    INVALID_MULTIPART(190130, "Malformed multipart body", Category.ENGINE, Severity.CRITICAL, 1),
    INSPECTION_FAILED(190900, "Inspection failed (internal error)", Category.ENGINE, Severity.CRITICAL, 1);

    private final int id;
    private final String ruleName;
    private final Category category;
    private final Severity severity;
    private final int paranoia;

    EngineRules(int id, String ruleName, Category category, Severity severity, int paranoia) {
        this.id = id;
        this.ruleName = ruleName;
        this.category = category;
        this.severity = severity;
        this.paranoia = paranoia;
    }

    public int id() {
        return id;
    }

    public int paranoia() {
        return paranoia;
    }

    public String ruleName() {
        return ruleName;
    }

    public Category category() {
        return category;
    }

    public Severity severity() {
        return severity;
    }

    public RuleMatch match(String target, String matched) {
        return new RuleMatch(id, ruleName, category, severity, target, matched);
    }
}
