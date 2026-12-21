package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.rules.Category;
import com.waf.zerotrustgateway.core.rules.Severity;

/**
 * One rule that fired.
 *
 * @param target the variable that matched, e.g. {@code ARGS:search}, or empty for whole-request checks
 * @param matched the matched text, shortened and with control characters replaced. Safe to log.
 */
public record RuleMatch(int ruleId, String ruleName, Category category, Severity severity, String target, String matched) {

    private static final int MAX_MATCHED = 120;

    public RuleMatch {
        matched = sanitize(matched);
    }

    public int score() {
        return severity.score();
    }

    static String sanitize(String text) {
        if (text == null) {
            return "";
        }
        String shortened = text.length() > MAX_MATCHED ? text.substring(0, MAX_MATCHED) + "…" : text;
        StringBuilder out = new StringBuilder(shortened.length());
        shortened.codePoints().forEach(cp -> {
            if (Character.isISOControl(cp) || cp == 0x2028 || cp == 0x2029) {
                out.append(String.format("\\x%02x", cp & 0xff));
            } else {
                out.appendCodePoint(cp);
            }
        });
        return out.toString();
    }
}
