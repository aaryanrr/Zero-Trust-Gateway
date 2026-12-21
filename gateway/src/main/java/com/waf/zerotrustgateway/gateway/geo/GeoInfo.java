package com.waf.zerotrustgateway.gateway.geo;

import org.jspecify.annotations.Nullable;

/** What the geo databases know about a client. Fields are null when unknown. */
public record GeoInfo(@Nullable String country, @Nullable Long asn, @Nullable String asOrganization) {

    public static final GeoInfo UNKNOWN = new GeoInfo(null, null, null);
}
