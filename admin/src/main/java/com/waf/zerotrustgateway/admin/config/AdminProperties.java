package com.waf.zerotrustgateway.admin.config;

import java.time.Duration;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Admin panel settings under {@code admin.*}.
 *
 * @param trustedProxies peers allowed to set the client IP via X-Forwarded-For (your nginx)
 * @param secretKey base64 32-byte key that encrypts TOTP secrets at rest. If unset, one is
 *     generated into {@code secretKeyFile} on first start; keep that file (or set the variable)
 *     or every user must enrol TOTP again
 * @param cookieSecure send the session cookie only over HTTPS. Browsers treat
 *     {@code http://localhost} as secure, so local use works; set false only for plain-HTTP testing
 *     on another host
 * @param sessionIdleTimeout sign out after this long without a request
 * @param sessionMaxAge sign out after this long regardless
 * @param initialAdminPassword password for the first {@code admin} account; random (printed once
 *     to the log) if unset. It must be changed at first login either way
 * @param allowedOrigins extra Origin values accepted for API writes, besides the request's own host
 * @param eventsRetentionDays security events older than this are deleted
 */
@ConfigurationProperties(prefix = "admin")
public record AdminProperties(
        @Nullable List<String> trustedProxies,
        @Nullable String secretKey,
        @Nullable String secretKeyFile,
        @Nullable Boolean cookieSecure,
        @Nullable Duration sessionIdleTimeout,
        @Nullable Duration sessionMaxAge,
        @Nullable String initialAdminPassword,
        @Nullable List<String> allowedOrigins,
        @Nullable Integer eventsRetentionDays,
        @Nullable String eventsStream,
        @Nullable Alerts alerts) {

    /**
     * Webhook alerts: a summary of blocks and bans, at most once per {@code interval}.
     *
     * @param format SLACK (also Mattermost, Rocket.Chat), DISCORD, TEAMS or JSON (raw summary)
     * @param minEvents send only if at least this many matching events happened in the interval
     * @param actions which event actions count (default BLOCKED and BANNED)
     */
    public record Alerts(@Nullable String webhookUrl, @Nullable String format, @Nullable Duration interval,
            @Nullable Integer minEvents, @Nullable List<String> actions, @Nullable String panelUrl) {

        public Alerts {
            webhookUrl = webhookUrl == null || webhookUrl.isBlank() ? null : webhookUrl.strip();
            format = format == null || format.isBlank() ? "SLACK" : format.strip().toUpperCase();
            interval = interval == null ? Duration.ofMinutes(5) : interval;
            minEvents = minEvents == null ? 1 : minEvents;
            actions = actions == null || actions.isEmpty() ? List.of("BLOCKED", "BANNED") : List.copyOf(actions);
            panelUrl = panelUrl == null || panelUrl.isBlank() ? null : panelUrl.strip();
        }
    }

    public AdminProperties {
        trustedProxies = trustedProxies == null ? List.of("127.0.0.1", "::1") : List.copyOf(trustedProxies);
        secretKey = secretKey == null || secretKey.isBlank() ? null : secretKey.strip();
        secretKeyFile = secretKeyFile == null || secretKeyFile.isBlank() ? "./data/admin-secret.key" : secretKeyFile;
        cookieSecure = cookieSecure == null ? Boolean.TRUE : cookieSecure;
        sessionIdleTimeout = sessionIdleTimeout == null ? Duration.ofMinutes(30) : sessionIdleTimeout;
        sessionMaxAge = sessionMaxAge == null ? Duration.ofHours(12) : sessionMaxAge;
        initialAdminPassword = initialAdminPassword == null || initialAdminPassword.isBlank() ? null : initialAdminPassword;
        allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
        eventsRetentionDays = eventsRetentionDays == null ? 30 : eventsRetentionDays;
        eventsStream = eventsStream == null || eventsStream.isBlank() ? "waf:events" : eventsStream;
        alerts = alerts == null ? new Alerts(null, null, null, null, null, null) : alerts;
    }
}
