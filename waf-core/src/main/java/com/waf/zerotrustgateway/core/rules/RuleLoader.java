package com.waf.zerotrustgateway.core.rules;

import com.waf.zerotrustgateway.core.transform.Transform;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.PatternSyntaxException;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Loads rules from YAML. The format, one file per category:
 *
 * <pre>
 * rules:
 *   - id: 140110
 *     name: SQL injection - UNION SELECT
 *     category: SQLI
 *     severity: CRITICAL
 *     paranoia: 1
 *     targets: [ARGS, ARGS_NAMES, COOKIES, "HEADERS:referer"]
 *     transforms: [urlDecodeUni, replaceComments, compressWhitespace]
 *     regex: '(?i)\bunion\b\s*(?:all|distinct|select)\b'   # or: contains: [a, b]
 *     prefilter: [[union], [select]]   # optional fast pre-check, see Rule#prefilter
 *     tags: [owasp-a03]
 * </pre>
 *
 * Every error names the file and rule, and loading fails as a whole: a typo must stop startup,
 * not silently disable a rule.
 */
public final class RuleLoader {

    /** The built-in rule files, loaded from the classpath in this order. */
    public static final List<String> BUILT_IN_FILES = List.of(
            "waf-rules/scanners.yml",
            "waf-rules/path-traversal.yml",
            "waf-rules/rfi.yml",
            "waf-rules/rce.yml",
            "waf-rules/ssrf.yml",
            "waf-rules/sqli.yml",
            "waf-rules/nosqli.yml",
            "waf-rules/ldapi.yml",
            "waf-rules/xss.yml",
            "waf-rules/xxe.yml",
            "waf-rules/ssti.yml",
            "waf-rules/java.yml",
            "waf-rules/header-injection.yml",
            "waf-rules/prototype-pollution.yml",
            "waf-rules/file-upload.yml");

    private static final Set<String> KNOWN_KEYS = Set.of(
            "id", "name", "category", "severity", "paranoia", "targets", "transforms", "regex", "contains", "prefilter",
            "tags");

    private RuleLoader() {
    }

    /** Loads every built-in rule file. */
    public static RuleSet loadBuiltIn() {
        List<Rule> rules = new ArrayList<>();
        ClassLoader loader = RuleLoader.class.getClassLoader();
        for (String file : BUILT_IN_FILES) {
            try (InputStream in = loader.getResourceAsStream(file)) {
                if (in == null) {
                    throw new IllegalStateException("Built-in rule file missing from classpath: " + file);
                }
                rules.addAll(parse(new String(in.readAllBytes(), StandardCharsets.UTF_8), file));
            } catch (IOException e) {
                throw new IllegalStateException("Cannot read " + file, e);
            }
        }
        return new RuleSet(rules);
    }

    /** Loads an extra rule file from disk (custom rules, virtual patches). */
    public static RuleSet loadFile(Path path) {
        try {
            return new RuleSet(parse(Files.readString(path, StandardCharsets.UTF_8), path.toString()));
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read rule file " + path, e);
        }
    }

    /** Parses one YAML document. {@code source} only labels error messages. */
    public static List<Rule> parse(String yaml, String source) {
        Object root = new Yaml(new SafeConstructor(new LoaderOptions())).load(yaml);
        if (!(root instanceof Map<?, ?> map) || !(map.get("rules") instanceof List<?> entries)) {
            throw new IllegalArgumentException(source + ": expected a top-level 'rules:' list");
        }
        List<Rule> rules = new ArrayList<>();
        for (Object entry : entries) {
            if (!(entry instanceof Map<?, ?> fields)) {
                throw new IllegalArgumentException(source + ": every rule must be a mapping");
            }
            String label = source + " rule " + fields.get("id");
            try {
                rules.add(toRule(fields));
            } catch (RuntimeException e) {
                throw new IllegalArgumentException(label + ": " + e.getMessage(), e);
            }
        }
        return rules;
    }

    private static Rule toRule(Map<?, ?> fields) {
        for (Object key : fields.keySet()) {
            if (!KNOWN_KEYS.contains(String.valueOf(key))) {
                throw new IllegalArgumentException("unknown key '" + key + "'");
            }
        }
        int id = requiredInt(fields, "id");
        String name = requiredString(fields, "name");
        Category category = Category.parse(requiredString(fields, "category"));
        Severity severity = Severity.parse(requiredString(fields, "severity"));
        int paranoia = fields.containsKey("paranoia") ? requiredInt(fields, "paranoia") : 1;
        List<Target> targets = stringList(fields, "targets", true).stream().map(Target::parse).toList();
        List<Transform> transforms = stringList(fields, "transforms", false).stream()
                .map(Transform::fromRuleName).toList();
        List<String> tags = stringList(fields, "tags", false);

        boolean hasRegex = fields.containsKey("regex");
        boolean hasContains = fields.containsKey("contains");
        if (hasRegex == hasContains) {
            throw new IllegalArgumentException("exactly one of 'regex' or 'contains' is required");
        }
        Operator operator;
        if (hasRegex) {
            try {
                operator = Operator.Regex.compile(requiredString(fields, "regex"));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("invalid regex: " + e.getDescription());
            }
        } else {
            operator = new Operator.Contains(stringList(fields, "contains", true));
        }
        return new Rule(id, name, category, severity, paranoia, targets, transforms, operator, prefilter(fields), tags);
    }

    /** {@code prefilter: [a, b]} is one group; {@code prefilter: [[a, b], [c]]} is several. */
    private static List<List<String>> prefilter(Map<?, ?> fields) {
        Object value = fields.get("prefilter");
        if (value == null) {
            return List.of();
        }
        if (!(value instanceof List<?> list) || list.isEmpty()) {
            throw new IllegalArgumentException("'prefilter' must be a non-empty list");
        }
        if (list.stream().allMatch(v -> v instanceof String)) {
            return List.of(list.stream().map(String.class::cast).toList());
        }
        List<List<String>> groups = new ArrayList<>();
        for (Object group : list) {
            if (!(group instanceof List<?> items) || items.stream().anyMatch(v -> !(v instanceof String))) {
                throw new IllegalArgumentException("'prefilter' must be a list of strings or a list of string lists");
            }
            groups.add(items.stream().map(String.class::cast).toList());
        }
        return groups;
    }

    private static int requiredInt(Map<?, ?> fields, String key) {
        if (!(fields.get(key) instanceof Integer value)) {
            throw new IllegalArgumentException("'" + key + "' must be an integer");
        }
        return value;
    }

    private static String requiredString(Map<?, ?> fields, String key) {
        Object value = fields.get(key);
        if (!(value instanceof String text) || text.isBlank()) {
            throw new IllegalArgumentException("'" + key + "' must be a non-empty string");
        }
        return text;
    }

    private static List<String> stringList(Map<?, ?> fields, String key, boolean required) {
        Object value = fields.get(key);
        if (value == null) {
            if (required) {
                throw new IllegalArgumentException("'" + key + "' is required");
            }
            return List.of();
        }
        if (!(value instanceof List<?> list) || list.stream().anyMatch(v -> !(v instanceof String))) {
            throw new IllegalArgumentException("'" + key + "' must be a list of strings");
        }
        return list.stream().map(String.class::cast).toList();
    }
}
