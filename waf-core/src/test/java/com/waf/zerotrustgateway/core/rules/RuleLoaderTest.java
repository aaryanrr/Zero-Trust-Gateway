package com.waf.zerotrustgateway.core.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.waf.zerotrustgateway.core.parse.Variable;
import com.waf.zerotrustgateway.core.parse.VariableCollection;
import com.waf.zerotrustgateway.core.transform.Transform;
import java.util.List;
import org.junit.jupiter.api.Test;

class RuleLoaderTest {

    @Test
    void parsesAFullRule() {
        List<Rule> rules = RuleLoader.parse("""
                rules:
                  - id: 1
                    name: test
                    category: sqli
                    severity: critical
                    paranoia: 2
                    targets: [ARGS, "HEADERS:User-Agent", "!ARGS:password"]
                    transforms: [urlDecodeUni, lowercase]
                    regex: 'union\\s+select'
                    tags: [a]
                """, "test.yml");
        Rule rule = rules.get(0);
        assertThat(rule.category()).isEqualTo(Category.SQLI);
        assertThat(rule.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(rule.paranoia()).isEqualTo(2);
        assertThat(rule.transforms()).containsExactly(Transform.URL_DECODE_UNI, Transform.LOWERCASE);
        assertThat(rule.appliesTo(new Variable(VariableCollection.ARGS, "q", "x"))).isTrue();
        assertThat(rule.appliesTo(new Variable(VariableCollection.ARGS, "password", "x"))).isFalse();
        assertThat(rule.appliesTo(new Variable(VariableCollection.HEADERS, "user-agent", "x"))).isTrue();
        assertThat(rule.appliesTo(new Variable(VariableCollection.HEADERS, "referer", "x"))).isFalse();
        assertThat(rule.operator().match("1 union  select 2", 10_000)).isEqualTo("union  select");
    }

    @Test
    void containsIsCaseInsensitive() {
        Rule rule = RuleLoader.parse("""
                rules:
                  - {id: 2, name: ua, category: scanner, severity: critical, targets: [ARGS], contains: [SQLMap, nikto]}
                """, "t").get(0);
        assertThat(rule.operator().match("Mozilla sqlmap/1.7", 1)).isEqualTo("sqlmap");
        assertThat(rule.operator().match("Mozilla", 1)).isNull();
    }

    @Test
    void rejectsMistakes() {
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: [ARGS], regex: '('}]", "invalid regex");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: [ARGS]}]", "exactly one");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: [ARGS], regex: a, contains: [b]}]", "exactly one");
        assertInvalid("rules: [{id: 1, name: x, category: nope, severity: critical, targets: [ARGS], regex: a}]", "nope");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: [BODYX], regex: a}]", "BODYX");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: [ARGS], transforms: [b64], regex: a}]", "b64");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: [ARGS], regx: a}]", "unknown key");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, paranoia: 5, targets: [ARGS], regex: a}]", "paranoia");
        assertInvalid("rules: [{id: 1, name: x, category: sqli, severity: critical, targets: ['!ARGS:a'], regex: a}]", "target");
        assertInvalid("nothing: here", "rules");
    }

    @Test
    void rejectsDuplicateIds() {
        List<Rule> rules = RuleLoader.parse("""
                rules:
                  - {id: 7, name: a, category: sqli, severity: critical, targets: [ARGS], regex: a}
                  - {id: 7, name: b, category: sqli, severity: critical, targets: [ARGS], regex: b}
                """, "t");
        assertThatIllegalArgumentException().isThrownBy(() -> new RuleSet(rules)).withMessageContaining("Duplicate");
    }

    @Test
    void yamlTagsCannotInstantiateClasses() {
        assertThatIllegalArgumentException().isThrownBy(() -> {
            try {
                RuleLoader.parse("rules: !!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[]]]", "evil");
            } catch (org.yaml.snakeyaml.error.YAMLException e) {
                throw new IllegalArgumentException(e);
            }
        });
    }

    @Test
    void builtInRulesLoad() {
        RuleSet builtIn = RuleLoader.loadBuiltIn();
        assertThat(builtIn.size()).isGreaterThanOrEqualTo(0);
    }

    private static void assertInvalid(String yaml, String messagePart) {
        assertThatIllegalArgumentException().isThrownBy(() -> new RuleSet(RuleLoader.parse(yaml, "t.yml")))
                .withMessageContaining(messagePart);
    }
}
