package com.waf.zerotrustgateway.gateway.config;

import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import com.waf.zerotrustgateway.core.net.TrustedProxies;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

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
}
