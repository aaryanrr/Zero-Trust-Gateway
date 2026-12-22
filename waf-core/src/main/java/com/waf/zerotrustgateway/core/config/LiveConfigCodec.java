package com.waf.zerotrustgateway.core.config;

import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** JSON form of {@link LiveConfig}, plus the Redis names both sides use. */
public final class LiveConfigCodec {

    /** Redis string holding the current config JSON. */
    public static final String KEY = "waf:config";
    /** Redis pub/sub channel; the message is the new version number. */
    public static final String CHANNEL = "waf:config:changed";
    /** Prefix of the per-gateway status keys ({@code waf:gateway:<instance-id>}). */
    public static final String GATEWAY_STATUS_PREFIX = "waf:gateway:";
    /** Prefix of ban keys ({@code waf:ban:<client>}); the value is a JSON reason. */
    public static final String BAN_PREFIX = "waf:ban:";

    private static final JsonMapper MAPPER = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .build();

    private LiveConfigCodec() {
    }

    public static String write(LiveConfig config) {
        return MAPPER.writeValueAsString(config);
    }

    public static LiveConfig read(String json) {
        return MAPPER.readValue(json, LiveConfig.class);
    }

    public static JsonMapper mapper() {
        return MAPPER;
    }
}
