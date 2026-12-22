package com.waf.zerotrustgateway.core.rules;

import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** The test a rule runs against each (transformed) value. */
public sealed interface Operator {

    /** Returns the matched text, or null if the value does not match. */
    @Nullable String match(String value, long budget);

    /** Matches a Java regular expression anywhere in the value. */
    record Regex(Pattern pattern) implements Operator {

        public static Regex compile(String regex) {
            return new Regex(Pattern.compile(regex));
        }

        @Override
        public @Nullable String match(String value, long budget) {
            Matcher matcher = pattern.matcher(new BudgetedCharSequence(value, budget));
            return matcher.find() ? matcher.group() : null;
        }
    }

    /** Case-insensitive substring match against a list of phrases. Linear, so no budget needed. */
    record Contains(List<String> phrases) implements Operator {

        public Contains {
            phrases = phrases.stream().map(p -> p.toLowerCase(Locale.ROOT)).toList();
            if (phrases.isEmpty() || phrases.stream().anyMatch(String::isEmpty)) {
                throw new IllegalArgumentException("contains needs at least one non-empty phrase");
            }
        }

        @Override
        public @Nullable String match(String value, long budget) {
            String lower = value.toLowerCase(Locale.ROOT);
            for (String phrase : phrases) {
                if (lower.contains(phrase)) {
                    return phrase;
                }
            }
            return null;
        }
    }
}
