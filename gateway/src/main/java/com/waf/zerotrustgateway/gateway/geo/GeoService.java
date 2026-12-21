package com.waf.zerotrustgateway.gateway.geo;

import com.maxmind.db.Reader;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Country and ASN lookup from local {@code .mmdb} files: MaxMind GeoLite2 (free account and
 * licence key) or DB-IP Lite (free, no account, CC BY 4.0). Lookups are in-memory and take
 * microseconds; nothing is sent anywhere.
 */
public final class GeoService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(GeoService.class);

    private final @Nullable Reader countryReader;
    private final @Nullable Reader asnReader;

    public GeoService(@Nullable String countryDb, @Nullable String asnDb) {
        this.countryReader = open(countryDb, "country");
        this.asnReader = open(asnDb, "ASN");
    }

    public boolean available() {
        return countryReader != null || asnReader != null;
    }

    public boolean hasCountry() {
        return countryReader != null;
    }

    public boolean hasAsn() {
        return asnReader != null;
    }

    @SuppressWarnings("unchecked")
    public GeoInfo lookup(InetAddress address) {
        String country = null;
        Long asn = null;
        String org = null;
        try {
            if (countryReader != null) {
                Map<String, Object> record = countryReader.get(address, Map.class);
                if (record != null) {
                    Object c = record.get("country");
                    if (!(c instanceof Map)) {
                        c = record.get("registered_country");
                    }
                    if (c instanceof Map<?, ?> m && m.get("iso_code") instanceof String code) {
                        country = code;
                    }
                }
            }
            if (asnReader != null) {
                Map<String, Object> record = asnReader.get(address, Map.class);
                if (record != null) {
                    if (record.get("autonomous_system_number") instanceof Number n) {
                        asn = n.longValue();
                    }
                    if (record.get("autonomous_system_organization") instanceof String o) {
                        org = o;
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            log.debug("Geo lookup failed for {}: {}", address.getHostAddress(), e.toString());
        }
        return country == null && asn == null ? GeoInfo.UNKNOWN : new GeoInfo(country, asn, org);
    }

    private static @Nullable Reader open(@Nullable String path, String kind) {
        if (path == null || path.isBlank()) {
            return null;
        }
        File file = new File(path);
        if (!file.isFile()) {
            // Not fatal: geo is optional, but say so loudly since blocking rules will not apply.
            log.warn("Geo {} database not found at {}; {} lookups are off", kind, path, kind);
            return null;
        }
        try {
            Reader reader = new Reader(file);
            log.info("Loaded geo {} database {} ({})", kind, path, reader.getMetadata().databaseType());
            return reader;
        } catch (IOException e) {
            throw new IllegalStateException("Cannot open geo " + kind + " database " + path, e);
        }
    }

    @Override
    public void close() throws IOException {
        if (countryReader != null) {
            countryReader.close();
        }
        if (asnReader != null) {
            asnReader.close();
        }
    }
}
