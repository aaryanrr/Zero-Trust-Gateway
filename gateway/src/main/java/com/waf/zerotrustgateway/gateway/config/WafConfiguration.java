package com.waf.zerotrustgateway.gateway.config;

import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import com.waf.zerotrustgateway.gateway.event.LoggingSecurityEventPublisher;
import com.waf.zerotrustgateway.gateway.event.RedisStreamSecurityEventPublisher;
import com.waf.zerotrustgateway.gateway.event.SecurityEventPublisher;
import com.waf.zerotrustgateway.gateway.event.SecurityEvents;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyFactory;
import com.waf.zerotrustgateway.gateway.policy.WafPolicyHolder;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.ArrayList;
import java.util.List;
import com.waf.zerotrustgateway.core.net.TrustedProxies;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;

@Configuration(proxyBeanMethods = false)
class WafConfiguration {

    private static final Logger log = LoggerFactory.getLogger(WafConfiguration.class);

    @Bean
    TrustedProxies trustedProxies(WafProperties properties) {
        // Invalid entries throw here, so a typo stops startup instead of silently trusting nothing.
        TrustedProxies proxies = TrustedProxies.of(properties.trustedProxies());
        log.info("WAF mode={} trustedProxies={}", properties.mode(), proxies.blocks());
        return proxies;
    }

    @Bean
    ClientIpResolver clientIpResolver(TrustedProxies trustedProxies) {
        return new ClientIpResolver(trustedProxies);
    }

    @Bean
    WafPolicyHolder wafPolicyHolder(WafProperties properties) {
        // Bad rules, exclusions or limits throw here and stop startup.
        WafPolicy policy = WafPolicyFactory.build(properties);
        log.info("WAF rules={} paranoia={} threshold={} maxBodyBytes={} routeOverrides={}",
                policy.inspector().ruleEngine().ruleSet().rules().size(), properties.paranoiaLevel(),
                properties.anomalyThreshold(), properties.maxBodyBytes(), properties.routes().keySet());
        return new WafPolicyHolder(policy);
    }

    @Bean
    SecurityEvents securityEvents(WafProperties properties, ReactiveStringRedisTemplate redis, MeterRegistry meters) {
        List<SecurityEventPublisher> publishers = new ArrayList<>();
        publishers.add(new LoggingSecurityEventPublisher());
        WafProperties.RedisStream stream = properties.events().redisStream();
        if (stream.enabled()) {
            publishers.add(new RedisStreamSecurityEventPublisher(redis, stream.key(), stream.maxLength()));
        }
        return new SecurityEvents(publishers, meters);
    }
}
