package com.waf.zerotrustgateway.core.engine;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RuleEngineTest {

    private static final RuleSet RULES = new RuleSet(RuleLoader.parse("""
            rules:
              - {id: 10, name: union, category: sqli, severity: critical, targets: [ARGS, ARGS_NAMES],
                 transforms: [urlDecodeUni, replaceComments], regex: '(?i)union\\s+select'}
              - {id: 20, name: notice, category: xss, severity: notice, targets: [ARGS], regex: '<b>'}
              - {id: 30, name: paranoid, category: xss, severity: critical, paranoia: 3, targets: [ARGS], regex: 'x'}
              - {id: 40, name: redos, category: sqli, severity: notice, targets: [HEADERS], regex: '^((a)+)+\\2$'}
            """, "test"));

    private final WafInspector inspector = new WafInspector(new ProtocolValidator(ProtocolPolicy.DEFAULTS),
            new RequestParser(ParseLimits.DEFAULTS), new RuleEngine(RULES));

    @Test
    void criticalMatchReachesThreshold() {
        InspectionResult result = inspect(get("q=1%2520UNION/**/SELECT%25202"), InspectionOptions.defaults());
        assertThat(result.matches()).extracting(RuleMatch::ruleId).containsExactly(10);
        assertThat(result.matches().get(0).target()).isEqualTo("ARGS:q");
        assertThat(result.anomalyScore()).isEqualTo(5);
        assertThat(result.isAttack()).isTrue();
    }

    @Test
    void lowSeverityAloneStaysBelowThreshold() {
        InspectionResult result = inspect(get("a=<b>&c=<b>"), InspectionOptions.defaults());
        assertThat(result.anomalyScore()).isEqualTo(4);
        assertThat(result.isAttack()).isFalse();
    }

    @Test
    void ruleFiresOncePerVariable() {
        InspectionResult result = inspect(get("a=union select union select"), InspectionOptions.defaults());
        assertThat(result.matches()).hasSize(1);
    }

    @Test
    void paranoiaLevelGatesRules() {
        assertThat(inspect(get("a=x"), InspectionOptions.defaults()).matches()).isEmpty();
        InspectionResult paranoid = inspect(get("a=x"), new InspectionOptions(3, 5, List.of(), 200_000));
        assertThat(paranoid.matches()).extracting(RuleMatch::ruleId).containsExactly(30);
    }

    @Test
    void catastrophicBacktrackingFailsClosed() {
        HttpRequestData request = HttpRequestData.builder("GET", "/")
                .header("Host", "example.com").header("User-Agent", "t")
                .header("X-Test", "a".repeat(40) + "!")
                .build();
        long start = System.nanoTime();
        InspectionResult result = inspect(request, InspectionOptions.defaults());
        long millis = (System.nanoTime() - start) / 1_000_000;

        assertThat(result.matches()).extracting(RuleMatch::ruleId).contains(EngineRules.INSPECTION_BUDGET_EXCEEDED.id());
        assertThat(result.isAttack()).isTrue();
        assertThat(millis).isLessThan(2_000);
    }

    @Test
    void exclusionsAreNarrow() {
        RuleExclusion exclusion = RuleExclusion.of(Set.of(10), "/api/v1/reviews", List.of("ARGS:review"));
        InspectionOptions options = new InspectionOptions(1, 5, List.of(exclusion), 200_000);

        assertThat(inspect(request("/api/v1/reviews/7", "review=union select"), options).matches()).isEmpty();
        // Other argument on the same path: still inspected.
        assertThat(inspect(request("/api/v1/reviews", "other=union select"), options).matches()).hasSize(1);
        // Same argument on a sibling path that only shares the prefix text: still inspected.
        assertThat(inspect(request("/api/v1/reviewsX", "review=union select"), options).matches()).hasSize(1);
        // Traversal in the path cannot reach the excluded prefix.
        assertThat(inspect(request("/api/v1/reviews/../search", "review=union select"), options).matches()).hasSize(1);
    }

    @Test
    void wholeRequestExclusionCoversProtocolRules() {
        HttpRequestData request = HttpRequestData.builder("TRACE", "/legacy").header("Host", "h").header("User-Agent", "t").build();
        assertThat(inspect(request, InspectionOptions.defaults()).matches()).extracting(RuleMatch::ruleId)
                .containsExactly(EngineRules.METHOD_NOT_ALLOWED.id());

        RuleExclusion exclusion = RuleExclusion.of(Set.of(EngineRules.METHOD_NOT_ALLOWED.id()), "/legacy", List.of());
        assertThat(inspect(request, new InspectionOptions(1, 5, List.of(exclusion), 200_000)).matches()).isEmpty();
    }

    @Test
    void parseFindingsBecomeMatches() {
        HttpRequestData request = HttpRequestData.builder("POST", "/").header("Host", "h").header("User-Agent", "t")
                .body("application/json", "{broken").build();
        assertThat(inspect(request, InspectionOptions.defaults()).matches()).extracting(RuleMatch::ruleId)
                .containsExactly(EngineRules.INVALID_JSON.id());
    }

    @Test
    void matchedTextIsSanitized() {
        RuleMatch match = new RuleMatch(1, "n", com.waf.zerotrustgateway.core.rules.Category.SQLI,
                com.waf.zerotrustgateway.core.rules.Severity.CRITICAL, "t", "a\r\nb" + "x".repeat(200));
        assertThat(match.matched()).startsWith("a\\x0d\\x0ab").hasSizeLessThan(140).doesNotContain("\n");
    }

    private InspectionResult inspect(HttpRequestData request, InspectionOptions options) {
        return inspector.inspect(request, options);
    }

    private static HttpRequestData get(String query) {
        return request("/search", query);
    }

    private static HttpRequestData request(String path, String query) {
        return HttpRequestData.builder("GET", path).query(query).header("Host", "example.com")
                .header("User-Agent", "test").build();
    }
}
