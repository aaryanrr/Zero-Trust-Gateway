package com.waf.zerotrustgateway.core.ip;

import com.waf.zerotrustgateway.core.net.Bogons;
import com.waf.zerotrustgateway.core.net.CidrBlock;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads IP blocklists in the common formats: one address or CIDR per line with {@code #} or
 * {@code ;} comments (FireHOL netsets, Spamhaus DROP text, Tor exit list, Emerging Threats,
 * AbuseIPDB plain text) and newline-delimited JSON with a {@code cidr} or {@code ip} field
 * (Spamhaus DROP JSON).
 *
 * <p>Private and reserved ranges, and blocks wider than /8 (IPv4) or /16 (IPv6), are dropped: a
 * broken or poisoned feed must not be able to block the whole internet or your own network.
 */
public final class FeedParser {

    private static final Pattern JSON_CIDR = Pattern.compile("\"(?:cidr|ip|ipAddress)\"\\s*:\\s*\"([^\"]+)\"");

    private FeedParser() {
    }

    public record Result(List<CidrBlock> blocks, int invalid, int skipped) {
    }

    public static Result parse(String text) {
        List<CidrBlock> blocks = new ArrayList<>();
        int invalid = 0;
        int skipped = 0;
        for (String rawLine : text.split("\r?\n")) {
            String line = rawLine.strip();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";") || line.startsWith("//")) {
                continue;
            }
            String token;
            if (line.startsWith("{")) {
                Matcher m = JSON_CIDR.matcher(line);
                if (!m.find()) {
                    continue; // metadata line
                }
                token = m.group(1);
            } else {
                token = line.split("[\\s;,#]+", 2)[0];
            }
            CidrBlock block;
            try {
                block = CidrBlock.parse(token);
            } catch (IllegalArgumentException e) {
                invalid++;
                continue;
            }
            int minPrefix = block.isIpv6() ? 16 : 8;
            if (block.prefixLength() < minPrefix || Bogons.SET.overlaps(block)) {
                skipped++;
                continue;
            }
            blocks.add(block);
        }
        return new Result(blocks, invalid, skipped);
    }
}
