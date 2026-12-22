package com.waf.zerotrustgateway.core.positive;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.jspecify.annotations.Nullable;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Positive security from an OpenAPI 3 document: only the operations it describes are allowed,
 * with their required parameters, declared content types and JSON bodies that fit the schema.
 *
 * <p>Covers the parts of OpenAPI that matter for filtering (local {@code $ref}s, path templates,
 * query/header/path parameters, {@code type}, {@code required}, {@code properties},
 * {@code additionalProperties}, {@code items}, {@code enum}, lengths, ranges, {@code pattern},
 * {@code allOf}/{@code anyOf}/{@code oneOf}, {@code nullable}). Unknown keywords are ignored, so a
 * spec never causes false positives for features this validator does not understand.
 */
public final class OpenApiValidator {

    private static final Set<String> METHODS = Set.of("get", "put", "post", "delete", "options", "head", "patch", "trace");
    private static final int MAX_ERRORS = 5;
    private static final int MAX_DEPTH = 64;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final Map<String, Object> root;
    private final String basePath;
    private final List<PathEntry> paths = new ArrayList<>();
    private final Map<String, Pattern> patterns = new HashMap<>();

    private record PathEntry(String template, Pattern regex, List<String> names, int literals,
            Map<String, Object> item) {
    }

    private OpenApiValidator(Map<String, Object> root, String basePath) {
        this.root = root;
        this.basePath = basePath;
        Map<String, Object> pathMap = map(root.get("paths"));
        if (pathMap == null || pathMap.isEmpty()) {
            throw new IllegalArgumentException("OpenAPI document has no paths");
        }
        for (Map.Entry<String, Object> e : pathMap.entrySet()) {
            Map<String, Object> item = map(e.getValue());
            if (item != null) {
                paths.add(compile(e.getKey(), item));
            }
        }
        // Literal segments win over templates: /users/me before /users/{id}.
        paths.sort(Comparator.comparingInt(PathEntry::literals).reversed());
    }

    /** Parses a YAML or JSON OpenAPI 3 document. */
    @SuppressWarnings("unchecked")
    public static OpenApiValidator load(String text, @Nullable String basePathOverride) {
        LoaderOptions options = new LoaderOptions();
        options.setMaxAliasesForCollections(50);
        Object parsed = new Yaml(new SafeConstructor(options)).load(text);
        if (!(parsed instanceof Map<?, ?> m)) {
            throw new IllegalArgumentException("OpenAPI document must be an object");
        }
        Map<String, Object> root = (Map<String, Object>) m;
        Object version = root.get("openapi");
        if (version == null || !String.valueOf(version).startsWith("3.")) {
            throw new IllegalArgumentException("Only OpenAPI 3.x documents are supported");
        }
        return new OpenApiValidator(root, basePathOverride != null ? trimSlash(basePathOverride) : serverBasePath(root));
    }

    /** Returns the violations (empty if the request fits the document). */
    public List<String> validate(HttpRequestData request) {
        List<String> errors = new ArrayList<>();
        String path = UrlDecoding.decode(request.rawPath(), false);
        if (!basePath.isEmpty()) {
            if (!path.equals(basePath) && !path.startsWith(basePath + "/")) {
                errors.add("Path " + shorten(path) + " is outside the API base path " + basePath);
                return errors;
            }
            path = path.substring(basePath.length());
            if (path.isEmpty()) {
                path = "/";
            }
        }
        PathEntry entry = null;
        java.util.regex.Matcher matcher = null;
        for (PathEntry p : paths) {
            java.util.regex.Matcher m = p.regex().matcher(path);
            if (m.matches()) {
                entry = p;
                matcher = m;
                break;
            }
        }
        if (entry == null) {
            errors.add("Path " + shorten(path) + " is not in the API specification");
            return errors;
        }
        String method = request.method().toLowerCase(Locale.ROOT);
        Map<String, Object> operation = map(entry.item().get(method));
        if (operation == null) {
            if (method.equals("head") && map(entry.item().get("get")) != null) {
                operation = map(entry.item().get("get"));
            } else if (method.equals("options")) {
                return errors; // CORS preflight
            } else {
                errors.add("Method " + request.method() + " is not allowed for " + entry.template());
                return errors;
            }
        }

        Map<String, Map<String, Object>> parameters = new LinkedHashMap<>();
        for (Object p : list(entry.item().get("parameters"))) {
            addParameter(parameters, p);
        }
        for (Object p : list(operation.get("parameters"))) {
            addParameter(parameters, p);
        }
        Map<String, List<String>> query = parseQuery(request.rawQuery());
        for (Map<String, Object> param : parameters.values()) {
            String name = String.valueOf(param.get("name"));
            String in = String.valueOf(param.get("in"));
            boolean required = Boolean.TRUE.equals(param.get("required")) || in.equals("path");
            Map<String, Object> schema = resolve(map(param.get("schema")));
            List<String> values = switch (in) {
                case "query" -> query.getOrDefault(name, List.of());
                case "header" -> request.headerValues(name);
                case "path" -> {
                    int index = entry.names().indexOf(name);
                    yield index < 0 ? List.of() : List.of(UrlDecoding.decode(matcher.group(index + 1), false));
                }
                default -> null;
            };
            if (values == null) {
                continue;
            }
            if (values.isEmpty()) {
                if (required) {
                    errors.add("Missing required " + in + " parameter '" + name + "'");
                }
                continue;
            }
            if (schema != null) {
                for (String value : values) {
                    checkScalar(value, schema, in + " parameter '" + name + "'", errors);
                }
            }
            if (errors.size() >= MAX_ERRORS) {
                return errors;
            }
        }
        checkBody(request, resolve(map(operation.get("requestBody"))), errors);
        return errors.size() > MAX_ERRORS ? errors.subList(0, MAX_ERRORS) : errors;
    }

    private void checkBody(HttpRequestData request, @Nullable Map<String, Object> requestBody, List<String> errors) {
        byte[] body = request.body();
        if (requestBody == null) {
            if (body.length > 0) {
                errors.add("This operation does not accept a request body");
            }
            return;
        }
        if (body.length == 0) {
            if (Boolean.TRUE.equals(requestBody.get("required"))) {
                errors.add("Missing required request body");
            }
            return;
        }
        Map<String, Object> content = map(requestBody.get("content"));
        if (content == null || content.isEmpty()) {
            return;
        }
        String mediaType = request.mediaType();
        if (mediaType == null) {
            errors.add("Request body without Content-Type");
            return;
        }
        String matched = null;
        for (String declared : content.keySet()) {
            if (mediaMatches(declared.toLowerCase(Locale.ROOT), mediaType)) {
                matched = declared;
                break;
            }
        }
        if (matched == null) {
            errors.add("Content-Type " + mediaType + " is not accepted (expected " + String.join(", ", content.keySet()) + ")");
            return;
        }
        boolean json = mediaType.equals("application/json") || mediaType.endsWith("+json");
        Map<String, Object> schema = resolve(map(map(content.get(matched)) == null ? null : map(content.get(matched)).get("schema")));
        if (!json || schema == null) {
            return;
        }
        JsonNode node;
        try {
            node = JSON.readTree(new String(body, StandardCharsets.UTF_8));
        } catch (JacksonException e) {
            errors.add("Request body is not valid JSON");
            return;
        }
        checkNode(node, schema, "body", errors, 0);
    }

    // ---------------------------------------------------------------------------------------
    // Schema checks
    // ---------------------------------------------------------------------------------------

    private void checkNode(JsonNode node, Map<String, Object> schemaIn, String where, List<String> errors, int depth) {
        if (errors.size() >= MAX_ERRORS || depth > MAX_DEPTH) {
            return;
        }
        Map<String, Object> schema = resolve(schemaIn);
        if (schema == null) {
            return;
        }
        for (Object part : list(schema.get("allOf"))) {
            checkNode(node, map(part), where, errors, depth + 1);
        }
        if (schema.get("anyOf") != null || schema.get("oneOf") != null) {
            boolean one = schema.get("oneOf") != null;
            int fits = 0;
            for (Object part : list(schema.get(one ? "oneOf" : "anyOf"))) {
                List<String> sub = new ArrayList<>();
                checkNode(node, map(part), where, sub, depth + 1);
                if (sub.isEmpty()) {
                    fits++;
                }
            }
            if (fits == 0 || (one && fits > 1)) {
                errors.add(where + " does not match " + (one ? "exactly one" : "any") + " of the allowed schemas");
                return;
            }
        }
        if (node.isNull()) {
            if (!Boolean.TRUE.equals(schema.get("nullable")) && schema.get("type") != null
                    && !typeAllows(schema.get("type"), "null")) {
                errors.add(where + " must not be null");
            }
            return;
        }
        Object type = schema.get("type");
        if (type != null && !typeAllows(type, jsonType(node))
                && !(jsonType(node).equals("integer") && typeAllows(type, "number"))) {
            errors.add(where + " must be " + type + ", got " + jsonType(node));
            return;
        }
        checkEnum(node.isString() ? node.asString() : node.toString(), node.isString(), schema, where, errors);
        if (node.isString()) {
            checkString(node.asString(), schema, where, errors);
        } else if (node.isNumber()) {
            checkNumber(node.asDouble(), schema, where, errors);
        } else if (node.isArray()) {
            Number min = num(schema.get("minItems"));
            Number max = num(schema.get("maxItems"));
            if (min != null && node.size() < min.intValue()) {
                errors.add(where + " needs at least " + min + " items");
            }
            if (max != null && node.size() > max.intValue()) {
                errors.add(where + " allows at most " + max + " items");
            }
            Map<String, Object> items = map(schema.get("items"));
            if (items != null) {
                for (int i = 0; i < node.size() && errors.size() < MAX_ERRORS; i++) {
                    checkNode(node.get(i), items, where + "[" + i + "]", errors, depth + 1);
                }
            }
        } else if (node.isObject()) {
            Map<String, Object> properties = map(schema.get("properties"));
            for (Object r : list(schema.get("required"))) {
                if (!node.has(String.valueOf(r))) {
                    errors.add(where + "." + r + " is required");
                }
            }
            Object additional = schema.get("additionalProperties");
            for (var field : node.properties()) {
                Map<String, Object> propertySchema = properties == null ? null : map(properties.get(field.getKey()));
                String child = where + "." + shorten(field.getKey());
                if (propertySchema != null) {
                    checkNode(field.getValue(), propertySchema, child, errors, depth + 1);
                } else if (Boolean.FALSE.equals(additional)) {
                    errors.add(child + " is not an allowed property");
                } else if (map(additional) != null) {
                    checkNode(field.getValue(), map(additional), child, errors, depth + 1);
                }
                if (errors.size() >= MAX_ERRORS) {
                    return;
                }
            }
        }
    }

    /** Parameters arrive as text; check them against a scalar schema. */
    private void checkScalar(String value, Map<String, Object> schema, String where, List<String> errors) {
        Object type = schema.get("type");
        String t = type == null ? "string" : String.valueOf(type);
        switch (t) {
            case "integer" -> {
                if (!value.matches("-?\\d{1,19}")) {
                    errors.add(where + " must be an integer");
                    return;
                }
                checkNumber(Double.parseDouble(value), schema, where, errors);
            }
            case "number" -> {
                try {
                    checkNumber(Double.parseDouble(value), schema, where, errors);
                } catch (NumberFormatException e) {
                    errors.add(where + " must be a number");
                    return;
                }
            }
            case "boolean" -> {
                if (!value.equals("true") && !value.equals("false")) {
                    errors.add(where + " must be true or false");
                    return;
                }
            }
            case "array" -> {
                Map<String, Object> items = resolve(map(schema.get("items")));
                if (items != null) {
                    for (String part : value.split(",", -1)) {
                        checkScalar(part, items, where, errors);
                    }
                }
                return;
            }
            default -> checkString(value, schema, where, errors);
        }
        checkEnum(value, true, schema, where, errors);
    }

    private void checkString(String value, Map<String, Object> schema, String where, List<String> errors) {
        Number min = num(schema.get("minLength"));
        Number max = num(schema.get("maxLength"));
        int length = value.codePointCount(0, value.length());
        if (min != null && length < min.intValue()) {
            errors.add(where + " is shorter than " + min + " characters");
        }
        if (max != null && length > max.intValue()) {
            errors.add(where + " is longer than " + max + " characters");
        }
        Object pattern = schema.get("pattern");
        if (pattern != null) {
            Pattern p = patterns.computeIfAbsent(String.valueOf(pattern), OpenApiValidator::compilePattern);
            if (p != null && !p.matcher(value).find()) {
                errors.add(where + " does not match the pattern " + shorten(String.valueOf(pattern)));
            }
        }
        Object format = schema.get("format");
        if ("uuid".equals(format) && !value.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")) {
            errors.add(where + " must be a UUID");
        } else if ("email".equals(format) && !value.matches("[^@\\s]{1,64}@[^@\\s]{1,255}")) {
            errors.add(where + " must be an email address");
        } else if ("date".equals(format) && !value.matches("\\d{4}-\\d{2}-\\d{2}")) {
            errors.add(where + " must be a date (YYYY-MM-DD)");
        }
    }

    private static void checkNumber(double value, Map<String, Object> schema, String where, List<String> errors) {
        Number min = num(schema.get("minimum"));
        Number max = num(schema.get("maximum"));
        if (min != null && (value < min.doubleValue()
                || (Boolean.TRUE.equals(schema.get("exclusiveMinimum")) && value == min.doubleValue()))) {
            errors.add(where + " is below the minimum " + min);
        }
        if (max != null && (value > max.doubleValue()
                || (Boolean.TRUE.equals(schema.get("exclusiveMaximum")) && value == max.doubleValue()))) {
            errors.add(where + " is above the maximum " + max);
        }
    }

    private static void checkEnum(String value, boolean isString, Map<String, Object> schema, String where, List<String> errors) {
        List<Object> allowed = list(schema.get("enum"));
        if (allowed.isEmpty()) {
            return;
        }
        for (Object a : allowed) {
            if (String.valueOf(a).equals(value) || (!isString && a instanceof Number n && n.toString().equals(value))) {
                return;
            }
        }
        errors.add(where + " must be one of " + shorten(allowed.toString()));
    }

    private static boolean typeAllows(Object type, String actual) {
        if (type instanceof List<?> types) {
            return types.stream().anyMatch(t -> String.valueOf(t).equals(actual));
        }
        return String.valueOf(type).equals(actual);
    }

    private static String jsonType(JsonNode node) {
        if (node.isObject()) {
            return "object";
        }
        if (node.isArray()) {
            return "array";
        }
        if (node.isString()) {
            return "string";
        }
        if (node.isIntegralNumber()) {
            return "integer";
        }
        if (node.isNumber()) {
            return "number";
        }
        if (node.isBoolean()) {
            return "boolean";
        }
        return "null";
    }

    // ---------------------------------------------------------------------------------------
    // Document helpers
    // ---------------------------------------------------------------------------------------

    private void addParameter(Map<String, Map<String, Object>> parameters, Object raw) {
        Map<String, Object> p = resolve(map(raw));
        if (p != null && p.get("name") != null && p.get("in") != null) {
            parameters.put(p.get("in") + ":" + p.get("name"), p);
        }
    }

    /** Follows local {@code $ref}s ("#/components/..."). */
    private @Nullable Map<String, Object> resolve(@Nullable Map<String, Object> node) {
        int hops = 0;
        while (node != null && node.get("$ref") instanceof String ref && hops++ < 20) {
            if (!ref.startsWith("#/")) {
                return null; // external refs are not followed: treat as "anything"
            }
            Object target = root;
            for (String part : ref.substring(2).split("/")) {
                Map<String, Object> m = map(target);
                target = m == null ? null : m.get(part.replace("~1", "/").replace("~0", "~"));
            }
            node = map(target);
        }
        return node;
    }

    private static PathEntry compile(String template, Map<String, Object> item) {
        StringBuilder regex = new StringBuilder();
        List<String> names = new ArrayList<>();
        int literals = 0;
        int i = 0;
        while (i < template.length()) {
            int open = template.indexOf('{', i);
            if (open < 0) {
                regex.append(Pattern.quote(template.substring(i)));
                literals += template.substring(i).length();
                break;
            }
            int close = template.indexOf('}', open);
            if (close < 0) {
                throw new IllegalArgumentException("Bad path template " + template);
            }
            regex.append(Pattern.quote(template.substring(i, open)));
            literals += open - i;
            names.add(template.substring(open + 1, close));
            regex.append("([^/]+)");
            i = close + 1;
        }
        return new PathEntry(template, Pattern.compile(regex + "/?"), names, literals, item);
    }

    private static String serverBasePath(Map<String, Object> root) {
        List<Object> servers = list(root.get("servers"));
        if (servers.isEmpty() || map(servers.get(0)) == null) {
            return "";
        }
        String url = String.valueOf(map(servers.get(0)).get("url"));
        try {
            String path = url.startsWith("/") ? url : URI.create(url.replaceAll("\\{[^}]*}", "x")).getPath();
            return trimSlash(path == null ? "" : path);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static String trimSlash(String path) {
        String p = path.strip();
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p.isEmpty() || p.startsWith("/") ? p : "/" + p;
    }

    private static boolean mediaMatches(String declared, String actual) {
        String d = declared.contains(";") ? declared.substring(0, declared.indexOf(';')).strip() : declared;
        if (d.equals("*/*") || d.equals(actual)) {
            return true;
        }
        return d.endsWith("/*") && actual.startsWith(d.substring(0, d.length() - 1));
    }

    private static Map<String, List<String>> parseQuery(@Nullable String raw) {
        Map<String, List<String>> result = new HashMap<>();
        if (raw == null || raw.isEmpty()) {
            return result;
        }
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = UrlDecoding.decode(eq < 0 ? pair : pair.substring(0, eq), true);
            String value = eq < 0 ? "" : UrlDecoding.decode(pair.substring(eq + 1), true);
            result.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        }
        return result;
    }

    private static @Nullable Pattern compilePattern(String regex) {
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static @Nullable Map<String, Object> map(@Nullable Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(@Nullable Object o) {
        return o instanceof List<?> l ? (List<Object>) l : List.of();
    }

    private static @Nullable Number num(@Nullable Object o) {
        return o instanceof Number n ? n : null;
    }

    private static String shorten(String s) {
        return s.length() <= 80 ? s : s.substring(0, 80) + "…";
    }
}
