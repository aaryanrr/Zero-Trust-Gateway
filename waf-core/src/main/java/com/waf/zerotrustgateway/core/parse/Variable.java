package com.waf.zerotrustgateway.core.parse;

import java.util.Objects;

/**
 * One value the rules inspect.
 *
 * @param collection where it came from
 * @param name its name inside the collection, e.g. the parameter or header name
 * @param value the value, decoded once
 */
public record Variable(VariableCollection collection, String name, String value) {

    public Variable {
        Objects.requireNonNull(collection, "collection");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(value, "value");
    }

    /** {@code COLLECTION:name}, the form used in rule targets, exclusions and events. */
    public String key() {
        return name.isEmpty() ? collection.name() : collection.name() + ":" + name;
    }
}
