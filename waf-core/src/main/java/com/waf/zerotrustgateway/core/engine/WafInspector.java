package com.waf.zerotrustgateway.core.engine;

import com.waf.zerotrustgateway.core.decode.UrlDecoding;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.parse.ParseFinding;
import com.waf.zerotrustgateway.core.parse.ParsedRequest;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.transform.Transform;
import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.parse.VariableCollection;
import com.waf.zerotrustgateway.core.upload.FileTypeChecker;
import java.util.ArrayList;
import java.util.List;

/**
 * The whole inspection in one call: protocol checks, parsing, then the rules. Thread-safe and
 * immutable; build a new one to change rules or policy.
 */
public final class WafInspector {

    private final ProtocolValidator protocolValidator;
    private final RequestParser parser;
    private final RuleEngine ruleEngine;

    public WafInspector(ProtocolValidator protocolValidator, RequestParser parser, RuleEngine ruleEngine) {
        this.protocolValidator = protocolValidator;
        this.parser = parser;
        this.ruleEngine = ruleEngine;
    }

    public RuleEngine ruleEngine() {
        return ruleEngine;
    }

    public InspectionResult inspect(HttpRequestData request, InspectionOptions options) {
        String normalizedPath = normalizedPath(request);
        List<RuleMatch> matches = new ArrayList<>();
        for (RuleMatch match : protocolValidator.validate(request)) {
            if (paranoiaOf(match.ruleId()) <= options.paranoiaLevel()
                    && !excludedWholeRequest(options, normalizedPath, match.ruleId())) {
                matches.add(match);
            }
        }

        ParsedRequest parsed = parser.parse(request);
        for (ParseFinding finding : parsed.findings()) {
            EngineRules rule = switch (finding.kind()) {
                case INVALID_JSON -> EngineRules.INVALID_JSON;
                case INVALID_MULTIPART -> EngineRules.INVALID_MULTIPART;
                case LIMIT_EXCEEDED -> EngineRules.PARSE_LIMIT_EXCEEDED;
            };
            if (!excludedWholeRequest(options, normalizedPath, rule.id())) {
                matches.add(rule.match("REQUEST_BODY", finding.detail()));
            }
        }

        matches.addAll(ruleEngine.evaluate(parsed, normalizedPath, options));
        matches.addAll(uploadMismatches(parsed, normalizedPath, options));
        int score = matches.stream().mapToInt(RuleMatch::score).sum();
        return new InspectionResult(matches, score, options.anomalyThreshold());
    }

    /** Uploads whose first bytes contradict their file name (or that contain executables). */
    private static List<RuleMatch> uploadMismatches(ParsedRequest parsed, String path, InspectionOptions options) {
        List<RuleMatch> result = new ArrayList<>();
        List<Variable> names = new ArrayList<>();
        List<Variable> contents = new ArrayList<>();
        for (Variable v : parsed.variables()) {
            if (v.collection() == VariableCollection.FILES) {
                names.add(v);
            } else if (v.collection() == VariableCollection.FILES_CONTENT) {
                contents.add(v);
            }
        }
        // The parser adds a part's name and content together, so they pair up by position.
        for (int i = 0; i < names.size() && i < contents.size(); i++) {
            String target = "FILES:" + names.get(i).name();
            if (excluded(options, path, EngineRules.FILE_TYPE_MISMATCH.id(), names.get(i))) {
                continue;
            }
            String reason = FileTypeChecker.mismatch(names.get(i).value(), contents.get(i).value());
            if (reason != null) {
                result.add(EngineRules.FILE_TYPE_MISMATCH.match(target, reason));
            }
        }
        return result;
    }

    private static boolean excluded(InspectionOptions options, String path, int ruleId, Variable file) {
        for (RuleExclusion exclusion : options.exclusions()) {
            if (exclusion.coversRule(ruleId) && exclusion.coversPath(path) && exclusion.coversVariable(file)) {
                return true;
            }
        }
        return false;
    }

    /** The decoded, dot-segment-free path used to match exclusions. */
    public static String normalizedPath(HttpRequestData request) {
        return Transform.NORMALIZE_PATH.apply(UrlDecoding.decode(request.rawPath(), false));
    }

    private static boolean excludedWholeRequest(InspectionOptions options, String path, int ruleId) {
        for (RuleExclusion exclusion : options.exclusions()) {
            if (exclusion.coversRule(ruleId) && exclusion.coversPath(path) && exclusion.targets().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static int paranoiaOf(int ruleId) {
        for (EngineRules rule : EngineRules.values()) {
            if (rule.id() == ruleId) {
                return rule.paranoia();
            }
        }
        return 1;
    }
}
