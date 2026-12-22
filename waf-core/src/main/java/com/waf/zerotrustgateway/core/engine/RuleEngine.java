package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.parse.ParsedRequest;
import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.rules.InspectionBudgetExceededException;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import com.waf.zerotrustgateway.core.transform.Transform;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs the YAML rules over a parsed request.
 *
 * <p>Each rule fires at most once per variable. Transformed values are cached per variable, so
 * rules sharing a transform chain (or its first steps) decode each value only once.
 *
 * <p>Transform chains are numbered once, at construction, as nodes of a tree: node 0 is the raw
 * value and each other node is its parent plus one transform. A rule then only needs its path of
 * node ids, and the per-value cache is a plain array indexed by node: no hashing or list
 * comparison per rule and value, which dominated inspection time before.
 */
public final class RuleEngine {

    /** Budget multiplier per character, so long values are not unfairly cut short. */
    private static final int BUDGET_PER_CHAR = 64;
    private static final int[] RAW = new int[0];

    private final RuleSet ruleSet;
    private final List<Rule> rules;
    /** Per rule (same index as {@link #rules}): node path of its transform chain. */
    private final int[][] paths;
    /** Per rule: node path of its chain plus a final lowercase, or null without a prefilter. */
    private final int[][] prefilterPaths;
    /** Per node: the transform that produces it from its parent (null for node 0). */
    private final Transform[] nodeTransforms;
    /** Per node: its parent node. */
    private final int[] nodeParents;

    public RuleEngine(RuleSet ruleSet) {
        this.ruleSet = ruleSet;
        this.rules = List.copyOf(ruleSet.rules());
        Map<List<Transform>, Integer> ids = new HashMap<>();
        List<Transform> transforms = new ArrayList<>();
        List<Integer> parents = new ArrayList<>();
        ids.put(List.of(), 0);
        transforms.add(null);
        parents.add(-1);
        paths = new int[rules.size()][];
        prefilterPaths = new int[rules.size()][];
        for (int r = 0; r < rules.size(); r++) {
            Rule rule = rules.get(r);
            paths[r] = path(rule.transforms(), ids, transforms, parents);
            if (!rule.prefilter().isEmpty()) {
                List<Transform> chain = new ArrayList<>(rule.transforms());
                chain.add(Transform.LOWERCASE);
                prefilterPaths[r] = path(chain, ids, transforms, parents);
            }
        }
        nodeTransforms = transforms.toArray(new Transform[0]);
        nodeParents = parents.stream().mapToInt(Integer::intValue).toArray();
    }

    private static int[] path(List<Transform> chain, Map<List<Transform>, Integer> ids, List<Transform> transforms,
            List<Integer> parents) {
        if (chain.isEmpty()) {
            return RAW;
        }
        int[] path = new int[chain.size()];
        int parent = 0;
        for (int k = 1; k <= chain.size(); k++) {
            List<Transform> prefix = List.copyOf(chain.subList(0, k));
            Integer id = ids.get(prefix);
            if (id == null) {
                id = transforms.size();
                ids.put(prefix, id);
                transforms.add(chain.get(k - 1));
                parents.add(parent);
            }
            path[k - 1] = id;
            parent = id;
        }
        return path;
    }

    public RuleSet ruleSet() {
        return ruleSet;
    }

    public List<RuleMatch> evaluate(ParsedRequest parsed, String normalizedPath, InspectionOptions options) {
        List<RuleExclusion> exclusions = options.exclusions().stream()
                .filter(e -> e.coversPath(normalizedPath))
                .toList();
        List<Variable> variables = parsed.variables();
        String[][] caches = new String[variables.size()][];

        List<RuleMatch> matches = new ArrayList<>();
        for (int r = 0; r < rules.size(); r++) {
            Rule rule = rules.get(r);
            if (rule.paranoia() > options.paranoiaLevel()) {
                continue;
            }
            for (int i = 0; i < variables.size(); i++) {
                Variable variable = variables.get(i);
                if (!rule.appliesTo(variable) || (!exclusions.isEmpty() && excluded(exclusions, rule.id(), variable))) {
                    continue;
                }
                int[] prefilterPath = prefilterPaths[r];
                if (prefilterPath != null
                        && !rule.passesPrefilter(transformed(caches, i, variable, prefilterPath))) {
                    continue;
                }
                String value = transformed(caches, i, variable, paths[r]);
                long budget = Math.max(options.regexBudgetPerValue(), (long) value.length() * BUDGET_PER_CHAR);
                try {
                    String matched = rule.operator().match(value, budget);
                    if (matched != null) {
                        matches.add(new RuleMatch(rule.id(), rule.name(), rule.category(), rule.severity(),
                                variable.key(), matched));
                    }
                } catch (InspectionBudgetExceededException e) {
                    if (!excluded(exclusions, EngineRules.INSPECTION_BUDGET_EXCEEDED.id(), variable)) {
                        matches.add(EngineRules.INSPECTION_BUDGET_EXCEEDED.match(variable.key(),
                                "rule " + rule.id()));
                    }
                }
            }
        }
        return matches;
    }

    private static boolean excluded(List<RuleExclusion> exclusions, int ruleId, Variable variable) {
        for (RuleExclusion exclusion : exclusions) {
            if (exclusion.coversRule(ruleId) && exclusion.coversVariable(variable)) {
                return true;
            }
        }
        return false;
    }

    /** Applies a transform chain given as a node path, reusing every step already computed for this value. */
    private String transformed(String[][] caches, int index, Variable variable, int[] path) {
        if (path.length == 0) {
            return variable.value();
        }
        String[] cache = caches[index];
        if (cache == null) {
            cache = new String[nodeTransforms.length];
            caches[index] = cache;
        }
        // Find the deepest step already computed, then compute the rest from there.
        int k = path.length - 1;
        while (k >= 0 && cache[path[k]] == null) {
            k--;
        }
        String value = k < 0 ? variable.value() : cache[path[k]];
        for (int j = k + 1; j < path.length; j++) {
            value = nodeTransforms[path[j]].apply(value);
            cache[path[j]] = value;
        }
        return value;
    }
}
