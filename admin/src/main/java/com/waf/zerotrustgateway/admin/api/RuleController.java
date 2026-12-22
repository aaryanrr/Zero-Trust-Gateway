package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.liveconfig.ConfigService;
import com.waf.zerotrustgateway.admin.liveconfig.ConfigValidator;
import com.waf.zerotrustgateway.admin.security.Role;
import com.waf.zerotrustgateway.core.config.LiveConfig;
import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.engine.InspectionOptions;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.engine.ProtocolPolicy;
import com.waf.zerotrustgateway.core.engine.ProtocolValidator;
import com.waf.zerotrustgateway.core.engine.RuleEngine;
import com.waf.zerotrustgateway.core.engine.RuleExclusion;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.engine.WafInspector;
import com.waf.zerotrustgateway.core.http.Header;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.Operator;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import com.waf.zerotrustgateway.core.transform.Transform;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/** The rule catalogue, custom-rule validation and the request tester. */
@RestController
@RequestMapping("/api")
public class RuleController {

    private static final RuleSet BUILT_IN = RuleLoader.loadBuiltIn();

    private final ConfigService configs;

    public RuleController(ConfigService configs) {
        this.configs = configs;
    }

    public record RuleView(int id, String name, String category, String severity, int paranoia, List<String> targets,
            List<String> transforms, @Nullable String pattern, List<String> tags, String source, boolean disabled) {
    }

    public record ValidateRequest(@Nullable String yaml) {
    }

    public record TestRequest(@Nullable String method, @Nullable String path, @Nullable Map<String, String> headers,
            @Nullable String body, @Nullable Integer paranoiaLevel) {
    }

    public record TestResult(boolean attack, int score, int threshold, List<SecurityEvent.Match> matches, long micros) {
    }

    @GetMapping("/rules")
    public Mono<List<RuleView>> rules(ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return configs.current().map(config -> {
            Set<Integer> disabled = config.disabledRuleIds() == null ? Set.of() : config.disabledRuleIds();
            List<RuleView> views = new ArrayList<>();
            for (EngineRules r : EngineRules.values()) {
                views.add(new RuleView(r.id(), r.ruleName(), r.category().name(), r.severity().name(), r.paranoia(),
                        List.of(), List.of(), null, List.of(), "engine", false));
            }
            BUILT_IN.rules().forEach(r -> views.add(view(r, "built-in", disabled.contains(r.id()))));
            safeCustom(config).forEach(r -> views.add(view(r, "custom", disabled.contains(r.id()))));
            return views;
        });
    }

    @PostMapping("/rules/validate")
    public Map<String, Object> validate(@RequestBody ValidateRequest body, ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        try {
            List<Rule> rules = ConfigValidator.customRules(body.yaml());
            return Map.of("valid", true, "rules", rules.stream().map(r -> view(r, "custom", false)).toList());
        } catch (IllegalArgumentException e) {
            return Map.of("valid", false, "error", e.getMessage());
        }
    }

    /**
     * Runs a request through the rules with the live config's rules, exclusions, paranoia and
     * threshold (and the default protocol policy). Nothing is sent anywhere.
     */
    @PostMapping("/tester")
    public Mono<TestResult> test(@RequestBody TestRequest body, ServerWebExchange exchange) {
        Auth.require(exchange, Role.VIEWER);
        return configs.current().publishOn(Schedulers.parallel()).map(config -> {
            RuleSet rules = BUILT_IN.plus(new RuleSet(safeCustom(config)));
            Set<Integer> disabled = config.disabledRuleIds() == null ? Set.of() : config.disabledRuleIds();
            if (!disabled.isEmpty()) {
                rules = new RuleSet(rules.rules().stream().filter(r -> !disabled.contains(r.id())).toList());
            }
            WafInspector inspector = new WafInspector(new ProtocolValidator(ProtocolPolicy.DEFAULTS),
                    new RequestParser(ParseLimits.DEFAULTS), new RuleEngine(rules));
            List<RuleExclusion> exclusions = config.exclusions() == null ? List.of() : config.exclusions().stream()
                    .map(e -> RuleExclusion.of(e.ruleIds(), e.pathPrefix(), e.targets() == null ? List.of() : e.targets()))
                    .toList();
            int paranoia = body.paranoiaLevel() != null ? body.paranoiaLevel()
                    : config.paranoiaLevel() != null ? config.paranoiaLevel() : 1;
            int threshold = config.anomalyThreshold() != null ? config.anomalyThreshold() : 5;
            InspectionOptions options = new InspectionOptions(Math.max(1, Math.min(4, paranoia)), threshold, exclusions,
                    InspectionOptions.DEFAULT_REGEX_BUDGET);
            HttpRequestData request = request(body);
            long start = System.nanoTime();
            InspectionResult result = inspector.inspect(request, options);
            long micros = (System.nanoTime() - start) / 1000;
            return new TestResult(result.isAttack(), result.anomalyScore(), result.threshold(),
                    result.matches().stream().map(SecurityEvent.Match::of).toList(), micros);
        });
    }

    private static HttpRequestData request(TestRequest body) {
        String method = body.method() == null || body.method().isBlank() ? "GET" : body.method().strip().toUpperCase();
        String target = body.path() == null || body.path().isBlank() ? "/" : body.path().strip();
        if (!target.startsWith("/")) {
            throw ApiException.badRequest("Path must start with '/'");
        }
        int q = target.indexOf('?');
        String path = q < 0 ? target : target.substring(0, q);
        String query = q < 0 ? null : target.substring(q + 1);
        List<Header> headers = new ArrayList<>();
        boolean hasHost = false;
        boolean hasUa = false;
        if (body.headers() != null) {
            for (var e : body.headers().entrySet()) {
                if (e.getKey() != null && !e.getKey().isBlank() && e.getValue() != null) {
                    headers.add(new Header(e.getKey().strip(), e.getValue()));
                    hasHost |= e.getKey().equalsIgnoreCase("host");
                    hasUa |= e.getKey().equalsIgnoreCase("user-agent");
                }
            }
        }
        if (!hasHost) {
            headers.add(new Header("Host", "example.com"));
        }
        if (!hasUa) {
            headers.add(new Header("User-Agent", "Mozilla/5.0 (request tester)"));
        }
        byte[] bytes = body.body() == null ? new byte[0] : body.body().getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 0 && headers.stream().noneMatch(h -> h.name().equalsIgnoreCase("content-length"))) {
            headers.add(new Header("Content-Length", Integer.toString(bytes.length)));
        }
        return new HttpRequestData(method, path, query, headers, bytes, null);
    }

    private static List<Rule> safeCustom(LiveConfig config) {
        try {
            return ConfigValidator.customRules(config.customRules());
        } catch (IllegalArgumentException e) {
            return List.of();
        }
    }

    private static RuleView view(Rule r, String source, boolean disabled) {
        String pattern = switch (r.operator()) {
            case Operator.Regex regex -> regex.pattern().pattern();
            case Operator.Contains contains -> "contains: " + String.join(", ", contains.phrases());
        };
        return new RuleView(r.id(), r.name(), r.category().name(), r.severity().name(), r.paranoia(),
                r.targets().stream().map(Object::toString).toList(),
                r.transforms().stream().map(Transform::ruleName).toList(), pattern, r.tags(), source, disabled);
    }
}
