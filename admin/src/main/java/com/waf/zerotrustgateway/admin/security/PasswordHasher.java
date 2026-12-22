package com.waf.zerotrustgateway.admin.security;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

/**
 * Argon2id with OWASP's recommended minimum (19 MiB memory, 2 iterations, 1 lane). Hashing takes
 * a few tens of milliseconds, which makes offline guessing of a leaked database expensive.
 */
public final class PasswordHasher {

    public static final int MIN_LENGTH = 12;
    public static final int MAX_LENGTH = 256;

    private final Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, 1, 19_456, 2);
    /** Verified against when the user does not exist, so timing does not reveal valid usernames. */
    private final String dummyHash = encoder.encode("dummy-password-for-timing");

    public String hash(String password) {
        return encoder.encode(password);
    }

    public boolean matches(String password, String hash) {
        return encoder.matches(password, hash);
    }

    public void burnTime(String password) {
        encoder.matches(password, dummyHash);
    }

    /** Returns null if acceptable, else the reason. */
    public static String policyViolation(String password, String username) {
        if (password == null || password.length() < MIN_LENGTH) {
            return "Password must be at least " + MIN_LENGTH + " characters";
        }
        if (password.length() > MAX_LENGTH) {
            return "Password must be at most " + MAX_LENGTH + " characters";
        }
        if (username != null && password.toLowerCase().contains(username.toLowerCase())) {
            return "Password must not contain the username";
        }
        if (password.chars().distinct().count() < 5) {
            return "Password is too repetitive";
        }
        return null;
    }
}
