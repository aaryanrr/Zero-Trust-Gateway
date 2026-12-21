package com.waf.zerotrustgateway.core.parse;

import java.util.ArrayDeque;
import java.util.Deque;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.exc.StreamConstraintsException;
import tools.jackson.core.json.JsonFactory;

/**
 * Flattens a JSON body into variables with a streaming parser (no object binding). Keys become
 * {@code ARGS_NAMES} and scalar values become {@code ARGS}, both named by their path, e.g.
 * {@code items[0].name}; an {@code ARGS_NAMES} value is that path too, so rules can see
 * {@code constructor.prototype}. Duplicate keys are all inspected.
 */
final class JsonBodyParser {

    private JsonBodyParser() {
    }

    static void parse(byte[] body, int maxDepth, VariableSink sink) {
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(maxDepth)
                        .maxNameLength(64 * 1024)
                        .build())
                .build();
        Deque<PathElement> path = new ArrayDeque<>();
        try (JsonParser parser = factory.createParser(ObjectReadContext.empty(), body)) {
            JsonToken token;
            String pendingName = null;
            while ((token = parser.nextToken()) != null) {
                switch (token) {
                    case PROPERTY_NAME -> {
                        pendingName = parser.currentName();
                        String name = pathOf(path, pendingName);
                        sink.add(VariableCollection.ARGS_NAMES, name, name);
                    }
                    case START_OBJECT, START_ARRAY -> {
                        path.addLast(new PathElement(childName(path, pendingName), token == JsonToken.START_ARRAY));
                        pendingName = null;
                    }
                    case END_OBJECT, END_ARRAY -> {
                        path.pollLast();
                        advanceArrayIndex(path);
                    }
                    default -> {
                        if (token.isScalarValue()) {
                            String name = pathOf(path, childName(path, pendingName));
                            String text = token == JsonToken.VALUE_NULL ? "null" : parser.getString();
                            if (!sink.addArgValueOnly(name, text == null ? "" : text)) {
                                return;
                            }
                            pendingName = null;
                            advanceArrayIndex(path);
                        }
                    }
                }
            }
        } catch (StreamConstraintsException e) {
            sink.finding(ParseFinding.Kind.LIMIT_EXCEEDED, "JSON: " + firstLine(e.getMessage()));
        } catch (JacksonException e) {
            sink.finding(ParseFinding.Kind.INVALID_JSON, firstLine(e.getOriginalMessage()));
        }
    }

    /** The name for the next child of the current container: the key, or the array index. */
    private static String childName(Deque<PathElement> path, String pendingName) {
        PathElement parent = path.peekLast();
        if (parent != null && parent.array) {
            return "[" + parent.index + "]";
        }
        return pendingName == null ? "" : pendingName;
    }

    private static String pathOf(Deque<PathElement> path, String leaf) {
        StringBuilder out = new StringBuilder();
        boolean first = true;
        for (PathElement element : path) {
            if (first) {
                // The root container has no name.
                first = false;
                continue;
            }
            append(out, element.name);
        }
        append(out, leaf);
        return out.toString();
    }

    private static void append(StringBuilder out, String segment) {
        if (segment.isEmpty()) {
            return;
        }
        if (!out.isEmpty() && !segment.startsWith("[")) {
            out.append('.');
        }
        out.append(segment);
    }

    private static void advanceArrayIndex(Deque<PathElement> path) {
        PathElement parent = path.peekLast();
        if (parent != null && parent.array) {
            parent.index++;
        }
    }

    private static String firstLine(String message) {
        if (message == null) {
            return "malformed JSON";
        }
        int newline = message.indexOf('\n');
        String line = newline < 0 ? message : message.substring(0, newline);
        return line.length() > 200 ? line.substring(0, 200) : line;
    }

    private static final class PathElement {
        final String name;
        final boolean array;
        int index;

        PathElement(String name, boolean array) {
            this.name = name;
            this.array = array;
        }
    }
}
