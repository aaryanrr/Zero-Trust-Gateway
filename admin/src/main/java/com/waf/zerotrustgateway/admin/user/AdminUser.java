package com.waf.zerotrustgateway.admin.user;

import com.waf.zerotrustgateway.admin.security.Role;
import java.time.Instant;
import org.jspecify.annotations.Nullable;

public record AdminUser(
        long id,
        String username,
        String passwordHash,
        Role role,
        @Nullable String totpSecret,
        long totpLastStep,
        boolean enabled,
        boolean mustChangePassword,
        int failedAttempts,
        @Nullable Instant lockedUntil,
        Instant createdAt,
        @Nullable Instant lastLoginAt) {

    public boolean totpEnrolled() {
        return totpSecret != null;
    }
}
