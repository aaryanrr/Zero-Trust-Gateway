package com.waf.zerotrustgateway.core.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Set;
import org.junit.jupiter.api.Test;

class RateLimitRuleTest {

    @Test
    void matchesPathPrefixBySegmentAndMethod() {
        RateLimitRule login = new RateLimitRule("login", "/api/v1/auth/login", Set.of("post"), "IP", 5, 60,
                RateLimitRule.Action.BAN, 0);
        assertThat(login.appliesTo("POST", "/api/v1/auth/login")).isTrue();
        assertThat(login.appliesTo("GET", "/api/v1/auth/login")).isFalse();
        assertThat(login.appliesTo("POST", "/api/v1/auth/loginx")).isFalse();
        assertThat(login.banSeconds()).isEqualTo(900);
        RateLimitRule all = new RateLimitRule("all", null, null, null, 100, 60, null, 0);
        assertThat(all.appliesTo("GET", "/anything")).isTrue();
        assertThat(all.key()).isEqualTo("IP");
    }

    @Test
    void rejectsBadDefinitions() {
        assertThatThrownBy(() -> new RateLimitRule("bad id", null, null, "IP", 1, 1, null, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RateLimitRule("x", null, null, "COOKIE", 1, 1, null, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new RateLimitRule("x", "api", null, "IP", 1, 1, null, 0))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
