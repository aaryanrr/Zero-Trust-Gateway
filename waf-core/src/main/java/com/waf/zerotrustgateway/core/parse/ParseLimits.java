package com.waf.zerotrustgateway.core.parse;

/**
 * Bounds on how much of a request is parsed. Exceeding any of them is reported as a
 * {@link ParseFinding.Kind#LIMIT_EXCEEDED} finding rather than silently skipping the rest, which
 * would let an attacker hide a payload after padding.
 *
 * @param maxArgs most query, form, JSON and multipart values combined
 * @param maxJsonDepth deepest JSON nesting accepted
 * @param maxMultipartParts most parts in a multipart body
 * @param maxFileContentInspected bytes of each uploaded file that are inspected
 */
public record ParseLimits(int maxArgs, int maxJsonDepth, int maxMultipartParts, int maxFileContentInspected) {

    public static final ParseLimits DEFAULTS = new ParseLimits(1_000, 32, 100, 64 * 1024);

    public ParseLimits {
        if (maxArgs < 1 || maxJsonDepth < 1 || maxMultipartParts < 1 || maxFileContentInspected < 0) {
            throw new IllegalArgumentException("Parse limits must be positive");
        }
    }
}
