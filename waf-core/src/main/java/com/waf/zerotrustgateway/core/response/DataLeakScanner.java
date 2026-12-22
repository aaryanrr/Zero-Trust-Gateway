package com.waf.zerotrustgateway.core.response;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds data a backend should never send: payment card numbers (checked with Luhn, so order
 * ids and timestamps do not trigger it) and error output that reveals internals (stack traces,
 * SQL errors). Can mask card numbers in place, keeping the length of the text.
 */
public final class DataLeakScanner {

    public enum Kind { CARD_NUMBER, STACK_TRACE, SQL_ERROR }

    public record Finding(Kind kind, String sample) {
    }

    public record Result(List<Finding> findings, String masked, boolean changed) {
        public boolean found() {
            return !findings.isEmpty();
        }
    }

    // 13-19 digits, optionally grouped with single spaces or dashes, not part of a longer number.
    private static final Pattern CARD = Pattern.compile("(?<![\\d.-])(?:\\d[ -]?){12,18}\\d(?![\\d-])");
    private static final Pattern STACK = Pattern.compile(
            "(?:\\n\\s*at (?:java|javax|jdk|sun|org\\.springframework|com|org|net|io)\\.[\\w$.]+\\([\\w$.]*(?:\\.java:\\d+|Native Method|Unknown Source)\\)"
                    + "|Exception in thread \"[^\"]*\" [\\w.]+(?:Exception|Error)"
                    + "|Traceback \\(most recent call last\\):"
                    + "|\\bat [\\w.]+\\.\\w+\\([^)]*\\) in [^\\n]+:line \\d+"
                    + "|<b>(?:Fatal|Parse) error</b>:|\\bPHP (?:Fatal|Parse) error:"
                    + "|\\bSystem\\.(?:NullReference|InvalidOperation|Argument)\\w*Exception\\b"
                    + "|\\bnode_modules/[\\w@./-]+\\.js:\\d+:\\d+\\))");
    private static final Pattern SQL = Pattern.compile(
            "You have an error in your SQL syntax|\\bSQLSTATE\\[\\w+\\]|\\bORA-\\d{5}\\b|PG::\\w+Error"
                    + "|org\\.postgresql\\.util\\.PSQLException|java\\.sql\\.SQL\\w*Exception"
                    + "|Unclosed quotation mark after the character string|SQLite3?::\\w*Exception"
                    + "|Microsoft OLE DB Provider for (?:ODBC|SQL Server)|\\bmysql_fetch_\\w+\\(\\)");

    private DataLeakScanner() {
    }

    /** Scans {@code text}; with {@code mask}, replaces all but the last four digits of card numbers with '*'. */
    public static Result scan(String text, boolean mask) {
        List<Finding> findings = new ArrayList<>();
        StringBuilder masked = null;
        Matcher m = CARD.matcher(text);
        while (m.find()) {
            String candidate = m.group();
            String digits = candidate.replaceAll("[ -]", "");
            if (digits.length() < 13 || digits.length() > 19 || !plausibleIssuer(digits) || !luhn(digits)
                    || inconsistentGrouping(candidate)) {
                continue;
            }
            findings.add(new Finding(Kind.CARD_NUMBER, "****" + digits.substring(digits.length() - 4)));
            if (mask) {
                if (masked == null) {
                    masked = new StringBuilder(text);
                }
                int keep = 4;
                for (int i = m.end() - 1; i >= m.start(); i--) {
                    char c = text.charAt(i);
                    if (Character.isDigit(c)) {
                        if (keep > 0) {
                            keep--;
                        } else {
                            masked.setCharAt(i, '*');
                        }
                    }
                }
            }
        }
        Matcher s = STACK.matcher(text);
        if (s.find()) {
            findings.add(new Finding(Kind.STACK_TRACE, sample(s.group())));
        }
        Matcher q = SQL.matcher(text);
        if (q.find()) {
            findings.add(new Finding(Kind.SQL_ERROR, sample(q.group())));
        }
        return new Result(List.copyOf(findings), masked == null ? text : masked.toString(), masked != null);
    }

    static boolean luhn(String digits) {
        int sum = 0;
        boolean twice = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (twice) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            twice = !twice;
        }
        return sum % 10 == 0;
    }

    /** Visa, Mastercard, Amex, Discover, JCB, Diners, UnionPay, Maestro prefixes. */
    private static boolean plausibleIssuer(String d) {
        char first = d.charAt(0);
        int two = Integer.parseInt(d.substring(0, 2));
        int four = Integer.parseInt(d.substring(0, 4));
        return first == '4'
                || (two >= 51 && two <= 55) || (four >= 2221 && four <= 2720)
                || two == 34 || two == 37
                || d.startsWith("6011") || d.startsWith("65") || (two == 64 && d.charAt(2) >= '4')
                || (four >= 3528 && four <= 3589)
                || two == 36 || two == 38 || (two == 30 && d.charAt(2) <= '5')
                || two == 62 || two == 50 || (two >= 56 && two <= 69);
    }

    /** "4111 1111 1111 1111" or plain digits are card-like; "4111-1 111 11-1111" is not. */
    private static boolean inconsistentGrouping(String candidate) {
        boolean space = candidate.indexOf(' ') >= 0;
        boolean dash = candidate.indexOf('-') >= 0;
        return space && dash;
    }

    private static String sample(String s) {
        String t = s.strip().replaceAll("\\s+", " ");
        return t.length() <= 100 ? t : t.substring(0, 100) + "…";
    }
}
