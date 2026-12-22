package com.waf.zerotrustgateway.core.engine;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Prefilters are only an optimisation: with and without them the engine must report exactly the
 * same matches for every corpus request. A failure here means a prefilter is missing a literal.
 */
class PrefilterConsistencyTest {

    @Test
    void prefiltersNeverHideAMatch() throws IOException {
        RuleSet withPrefilters = RuleLoader.loadBuiltIn();
        assertThat(withPrefilters.rules()).anyMatch(rule -> !rule.prefilter().isEmpty());
        RuleSet without = new RuleSet(withPrefilters.rules().stream().map(PrefilterConsistencyTest::strip).toList());

        WafInspector fast = inspector(withPrefilters);
        WafInspector reference = inspector(without);
        InspectionOptions options = new InspectionOptions(4, 5, List.of(), InspectionOptions.defaults().regexBudgetPerValue());

        List<String> differences = new ArrayList<>();
        for (String[] line : CorpusTest.read("corpus/attacks.tsv", 3)) {
            compare(fast, reference, options, line[1], line[2], differences);
        }
        for (String[] line : CorpusTest.read("corpus/benign.tsv", 2)) {
            compare(fast, reference, options, line[0], line[1], differences);
        }
        assertThat(differences).isEmpty();
    }

    private static void compare(WafInspector fast, WafInspector reference, InspectionOptions options, String where,
            String payload, List<String> differences) {
        var expected = reference.inspect(CorpusTest.build(where, payload), options).matches();
        var actual = fast.inspect(CorpusTest.build(where, payload), options).matches();
        if (!expected.equals(actual)) {
            differences.add(where + ": " + payload + " expected " + expected + " but got " + actual);
        }
    }

    private static Rule strip(Rule r) {
        return new Rule(r.id(), r.name(), r.category(), r.severity(), r.paranoia(), r.targets(), r.transforms(),
                r.operator(), List.of(), r.tags());
    }

    private static WafInspector inspector(RuleSet rules) {
        return new WafInspector(new ProtocolValidator(ProtocolPolicy.DEFAULTS), new RequestParser(ParseLimits.DEFAULTS),
                new RuleEngine(rules));
    }
}
