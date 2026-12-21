package com.waf.zerotrustgateway.core.rules;

import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.parse.VariableCollection;
import java.util.Locale;
import org.jspecify.annotations.Nullable;

/**
 * Which variables a rule (or exclusion) applies to: a whole collection ({@code ARGS}), one
 * member ({@code HEADERS:user-agent}), or with a leading '!' an exception
 * ({@code !ARGS:password}). Header and cookie names compare case-insensitively.
 */
public record Target(VariableCollection collection, @Nullable String name, boolean negated) {

    public static Target parse(String spec) {
        String value = spec.strip();
        boolean negated = value.startsWith("!");
        if (negated) {
            value = value.substring(1).strip();
        }
        int colon = value.indexOf(':');
        String collectionName = (colon < 0 ? value : value.substring(0, colon)).toUpperCase(Locale.ROOT);
        String name = colon < 0 ? null : value.substring(colon + 1);
        VariableCollection collection;
        try {
            collection = VariableCollection.valueOf(collectionName);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unknown target collection '" + collectionName + "' in '" + spec + "'");
        }
        if (name != null && name.isEmpty()) {
            throw new IllegalArgumentException("Empty name in target '" + spec + "'");
        }
        return new Target(collection, name, negated);
    }

    public boolean matches(Variable variable) {
        if (variable.collection() != collection) {
            return false;
        }
        if (name == null) {
            return true;
        }
        return caseInsensitive() ? name.equalsIgnoreCase(variable.name()) : name.equals(variable.name());
    }

    private boolean caseInsensitive() {
        return collection == VariableCollection.HEADERS
                || collection == VariableCollection.HEADER_NAMES
                || collection == VariableCollection.COOKIES
                || collection == VariableCollection.COOKIE_NAMES;
    }

    @Override
    public String toString() {
        return (negated ? "!" : "") + collection + (name == null ? "" : ":" + name);
    }
}
