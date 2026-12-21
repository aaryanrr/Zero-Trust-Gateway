package com.waf.zerotrustgateway.gateway.config;

import com.waf.zerotrustgateway.core.WafMode;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Gateway settings under the {@code waf.*} prefix.
 *
 * <p>These are the startup defaults. From phase 3 the admin panel pushes live changes through
 * Redis, and these values apply until the first push arrives (or whenever Redis is unreachable).
 *
 * @param mode default action for flagged requests
 * @param trustedProxies addresses or CIDR blocks whose {@code X-Forwarded-For} is believed. Keep
 *     this to your nginx host(s): any network listed here can choose the client IP the WAF sees.
 */
@Validated
@ConfigurationProperties(prefix = "waf")
public record WafProperties(@NotNull WafMode mode, @Nullable List<String> trustedProxies) {

    public WafProperties {
        trustedProxies = trustedProxies == null ? List.of() : List.copyOf(trustedProxies);
    }
}
