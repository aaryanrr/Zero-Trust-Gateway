package com.waf.zerotrustgateway.gateway.policy;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.engine.InspectionOptions;
import com.waf.zerotrustgateway.core.engine.ProtocolValidator;
import com.waf.zerotrustgateway.core.engine.RuleEngine;
import com.waf.zerotrustgateway.core.engine.RuleExclusion;
import com.waf.zerotrustgateway.core.engine.WafInspector;
import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.Rule;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import com.waf.zerotrustgateway.core.rules.RuleSet;
import com.waf.zerotrustgateway.gateway.config.WafProperties;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/** Builds a {@link WafPolicy} from {@link WafProperties}. Any invalid setting or rule fails here. */
public final class WafPolicyFactory {

    private WafPolicyFactory() {
    }

    public static WafPolicy build(WafProperties properties) {
        RuleSet rules = loadRules(properties.rules());
        WafInspector inspector = new WafInspector(
                new ProtocolValidator(properties.protocol().toPolicy()),
                new RequestParser(ParseLimits.DEFAULTS),
                new RuleEngine(rules));

        List<RuleExclusion> exclusions = properties.exclusions().stream()
                .map(e -> RuleExclusion.of(e.ruleIds(), e.pathPrefix(), e.targets()))
                .toList();

        WafPolicy.RoutePolicy defaults = new WafPolicy.RoutePolicy(properties.mode(),
                options(properties.paranoiaLevel(), properties.anomalyThreshold(), exclusions));
        Map<String, WafPolicy.RoutePolicy> routes = new HashMap<>();
        properties.routes().forEach((id, override) -> {
            WafMode mode = override.mode() == null ? properties.mode() : override.mode();
            int paranoia = override.paranoiaLevel() == null ? properties.paranoiaLevel() : override.paranoiaLevel();
            int threshold = override.anomalyThreshold() == null
                    ? properties.anomalyThreshold() : override.anomalyThreshold();
            routes.put(id, new WafPolicy.RoutePolicy(mode, options(paranoia, threshold, exclusions)));
        });
        return new WafPolicy(inspector, properties.maxBodyBytes(), defaults, routes);
    }

    private static InspectionOptions options(int paranoia, int threshold, List<RuleExclusion> exclusions) {
        return new InspectionOptions(paranoia, threshold, exclusions, InspectionOptions.DEFAULT_REGEX_BUDGET);
    }

    static RuleSet loadRules(WafProperties.Rules config) {
        RuleSet rules = RuleLoader.loadBuiltIn();
        for (String location : config.extraLocations()) {
            Path path = Path.of(location);
            if (Files.isDirectory(path)) {
                try (Stream<Path> files = Files.list(path)) {
                    for (Path file : files.filter(f -> f.toString().endsWith(".yml") || f.toString().endsWith(".yaml"))
                            .sorted().toList()) {
                        rules = rules.plus(RuleLoader.loadFile(file));
                    }
                } catch (IOException e) {
                    throw new UncheckedIOException("Cannot read rule directory " + path, e);
                }
            } else {
                rules = rules.plus(RuleLoader.loadFile(path));
            }
        }
        if (config.disabledIds().isEmpty()) {
            return rules;
        }
        List<Rule> kept = rules.rules().stream().filter(r -> !config.disabledIds().contains(r.id())).toList();
        return new RuleSet(kept);
    }
}
