package com.waf.zerotrustgateway.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RequestIdsTest {

    @Test
    void generatesUniqueValidIds() {
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < 1_000; i++) {
            String id = RequestIds.generate();
            assertThat(id).hasSize(32).matches("[0-9a-f]+");
            assertThat(RequestIds.isValid(id)).isTrue();
            ids.add(id);
        }
        assertThat(ids).hasSize(1_000);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", "short", "has space in it", "line\r\nbreak-injected", "<script>alert(1)</script>",
            "ok-but-way-too-long-ok-but-way-too-long-ok-but-way-too-long-ok-but-way-too-long-"
                    + "ok-but-way-too-long-ok-but-way-too-long-ok-but-way-too-long"
    })
    void rejectsUnsafeIds(String id) {
        assertThat(RequestIds.isValid(id)).isFalse();
    }

    @Test
    void acceptsNginxStyleIds() {
        assertThat(RequestIds.isValid("5f2b9c1e8a7d4e3f9b0c1d2e3f4a5b6c")).isTrue();
        assertThat(RequestIds.isValid("req-2026.12.21:abc")).isTrue();
    }
}
