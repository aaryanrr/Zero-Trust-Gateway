package com.waf.zerotrustgateway.admin.security;

import org.jspecify.annotations.Nullable;

/**
 * A browser session, stored in Redis under the SHA-256 of its token (the token itself is only in
 * the cookie). Sign-in is two steps: the password moves the session to {@code PASSWORD_OK}, a
 * valid TOTP code to {@code AUTHENTICATED}, and each step issues a new token.
 */
public record AdminSession(
        long userId,
        String username,
        Role role,
        Stage stage,
        String csrfToken,
        long createdAtMillis,
        long lastSeenMillis,
        @Nullable String pendingTotpSecret,
        boolean mustChangePassword,
        String clientIp) {

    public enum Stage {
        /** Password accepted; TOTP code (or enrolment) still needed. */
        PASSWORD_OK,
        AUTHENTICATED
    }

    public AdminSession withStage(Stage newStage) {
        return new AdminSession(userId, username, role, newStage, csrfToken, createdAtMillis, lastSeenMillis,
                pendingTotpSecret, mustChangePassword, clientIp);
    }

    public AdminSession withPendingTotp(@Nullable String secret) {
        return new AdminSession(userId, username, role, stage, csrfToken, createdAtMillis, lastSeenMillis, secret,
                mustChangePassword, clientIp);
    }

    public AdminSession withLastSeen(long millis) {
        return new AdminSession(userId, username, role, stage, csrfToken, createdAtMillis, millis, pendingTotpSecret,
                mustChangePassword, clientIp);
    }

    public AdminSession withMustChangePassword(boolean value) {
        return new AdminSession(userId, username, role, stage, csrfToken, createdAtMillis, lastSeenMillis,
                pendingTotpSecret, value, clientIp);
    }
}
