package com.waf.zerotrustgateway.core.net;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Optional;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Parses IP address literals coming from untrusted input (headers, config, threat feeds).
 *
 * <p>{@link InetAddress#getByName(String)} performs a DNS lookup for host names, which an attacker
 * could abuse (slow lookups, DNS exfiltration). This class only hands strings to the JDK after it
 * has checked that they are IP literals, so no DNS query is ever made.
 */
public final class IpAddresses {

    private static final Pattern IPV4 = Pattern.compile(
            "^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$");
    private static final Pattern IPV4_WITH_PORT = Pattern.compile("^([0-9.]+):(\\d{1,5})$");
    private static final Pattern BRACKETED_IPV6 = Pattern.compile("^\\[([0-9A-Fa-f:.]+)](?::(\\d{1,5}))?$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9A-Fa-f:.]+$");
    private static final int MAX_LITERAL_LENGTH = 64;

    private IpAddresses() {
    }

    /**
     * Parses an IP literal, tolerating the forms proxies commonly emit: {@code 1.2.3.4},
     * {@code 1.2.3.4:5678}, {@code ::1}, {@code [::1]} and {@code [::1]:5678}. IPv6 zone ids are
     * rejected. IPv4-mapped IPv6 addresses ({@code ::ffff:1.2.3.4}) come back as IPv4.
     *
     * @return the address, or empty if the value is not a valid IP literal
     */
    public static Optional<InetAddress> parse(@Nullable String value) {
        if (value == null) {
            return Optional.empty();
        }
        String candidate = value.strip();
        if (candidate.isEmpty() || candidate.length() > MAX_LITERAL_LENGTH) {
            return Optional.empty();
        }

        var bracketed = BRACKETED_IPV6.matcher(candidate);
        if (bracketed.matches()) {
            return isValidPort(bracketed.group(2)) ? parseIpv6(bracketed.group(1)) : Optional.empty();
        }
        var withPort = IPV4_WITH_PORT.matcher(candidate);
        if (withPort.matches()) {
            if (!isValidPort(withPort.group(2))) {
                return Optional.empty();
            }
            candidate = withPort.group(1);
        }
        if (IPV4.matcher(candidate).matches()) {
            return toAddress(candidate);
        }
        return parseIpv6(candidate);
    }

    /**
     * Parses a bare IP literal: no port, no brackets. Use it for configuration and threat feeds,
     * where those forms mean the entry is wrong.
     */
    public static Optional<InetAddress> parseStrict(@Nullable String value) {
        if (value == null) {
            return Optional.empty();
        }
        String candidate = value.strip();
        if (candidate.isEmpty() || candidate.length() > MAX_LITERAL_LENGTH) {
            return Optional.empty();
        }
        if (IPV4.matcher(candidate).matches()) {
            return toAddress(candidate);
        }
        return parseIpv6(candidate);
    }

    /** Returns true if {@code value} is a valid IP literal according to {@link #parse(String)}. */
    public static boolean isValid(@Nullable String value) {
        return parse(value).isPresent();
    }

    /** Canonical text form: dotted quad for IPv4, compressed lower-case form for IPv6. */
    public static String toCanonicalString(InetAddress address) {
        if (address instanceof Inet4Address) {
            return address.getHostAddress();
        }
        return compressIpv6(address.getAddress());
    }

    private static boolean isValidPort(@Nullable String port) {
        return port == null || Integer.parseInt(port) <= 65_535;
    }

    private static Optional<InetAddress> parseIpv6(String candidate) {
        // A ':' is mandatory, and only hex digits, ':' and '.' (embedded IPv4) are allowed.
        // That rules out host names and zone ids ("fe80::1%eth0"), so no DNS lookup can happen.
        if (candidate.indexOf(':') < 0 || !IPV6_CHARS.matcher(candidate).matches()) {
            return Optional.empty();
        }
        return toAddress(candidate);
    }

    private static Optional<InetAddress> toAddress(String literal) {
        try {
            return Optional.of(InetAddress.getByName(literal));
        } catch (UnknownHostException | SecurityException e) {
            return Optional.empty();
        }
    }

    private static String compressIpv6(byte[] bytes) {
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = ((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff);
        }
        // RFC 5952: replace the longest run (length >= 2) of zero groups with "::".
        int bestStart = -1;
        int bestLength = 0;
        for (int i = 0; i < 8; ) {
            if (groups[i] != 0) {
                i++;
                continue;
            }
            int start = i;
            while (i < 8 && groups[i] == 0) {
                i++;
            }
            if (i - start > bestLength) {
                bestStart = start;
                bestLength = i - start;
            }
        }
        if (bestLength < 2) {
            bestStart = -1;
        }
        var out = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                out.append("::");
                i += bestLength - 1;
                continue;
            }
            if (!out.isEmpty() && out.charAt(out.length() - 1) != ':') {
                out.append(':');
            }
            out.append(Integer.toHexString(groups[i]));
        }
        return out.toString();
    }
}
