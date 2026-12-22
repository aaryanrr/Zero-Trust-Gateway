package com.waf.zerotrustgateway.core.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.ratelimit.RateLimitRule;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class LiveConfigCodecTest {

    @Test
    void roundTripsAndIgnoresUnknownFields() {
        LiveConfig config = new LiveConfig(7, "2026-01-01T00:00:00Z", "admin", WafMode.BLOCK, 2, 7, 4096L,
                Map.of("api", new LiveConfig.RouteSettings(WafMode.DETECT, null, null, null)),
                List.of(new LiveConfig.Exclusion(Set.of(150100), "/x", List.of("ARGS:a"), "fp")),
                Set.of(140100), null,
                List.of(new RateLimitRule("login", "/login", Set.of("POST"), "IP", 5, 60, RateLimitRule.Action.BAN, 600)),
                new LiveConfig.AutoBan(true, 10, 300, 600, 86400),
                List.of(new LiveConfig.IpEntry("192.0.2.1", "office", null, "admin")), List.of(),
                new LiveConfig.Geo(Set.of("KP"), null, Set.of(64496L)),
                new LiveConfig.Reputation(Set.of("tor-exits"), 90), null, null);
        String json = LiveConfigCodec.write(config);
        assertThat(LiveConfigCodec.read(json)).isEqualTo(config);
        String withExtra = json.substring(0, json.length() - 1) + ",\"fromTheFuture\":true}";
        assertThat(LiveConfigCodec.read(withExtra).version()).isEqualTo(7);
        assertThat(LiveConfigCodec.read("{\"version\":1}").mode()).isNull();
    }
}
