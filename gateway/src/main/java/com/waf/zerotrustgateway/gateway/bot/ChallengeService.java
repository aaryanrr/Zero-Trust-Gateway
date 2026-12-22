package com.waf.zerotrustgateway.gateway.bot;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.jspecify.annotations.Nullable;

/**
 * Stateless proof-of-work challenge. The challenge names the client and the time it was issued,
 * signed with a key all gateways share; the client must find a nonce so that
 * {@code SHA-256(challenge ":" nonce)} starts with {@code difficulty} zero bits. A solved
 * challenge earns a signed pass cookie for the same client. Nothing is stored per client.
 */
public final class ChallengeService {

    public static final String COOKIE = "__waf_pass";
    public static final String ENDPOINT = "/__waf/challenge";
    static final Duration CHALLENGE_TTL = Duration.ofMinutes(5);
    static final Duration PASS_TTL = Duration.ofHours(1);

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private final byte[] key;
    private final Clock clock;

    public ChallengeService(byte[] key, Clock clock) {
        if (key.length < 16) {
            throw new IllegalArgumentException("Challenge key must be at least 16 bytes");
        }
        this.key = key.clone();
        this.clock = clock;
    }

    public static byte[] randomKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    /** A challenge for {@code subject}, valid for a few minutes. */
    public String issue(String subject, int difficulty) {
        String payload = B64.encodeToString((subject + "|" + now() + "|" + difficulty).getBytes(StandardCharsets.UTF_8));
        return payload + "." + sign("c", payload);
    }

    /** True if the challenge is genuine, fresh, for this client, and the nonce solves it. */
    public boolean verify(String challenge, String nonce, String subject) {
        if (nonce.length() > 32) {
            return false;
        }
        String[] fields = open("c", challenge);
        if (fields == null || fields.length != 3 || !fields[0].equals(subject)) {
            return false;
        }
        long issued;
        int difficulty;
        try {
            issued = Long.parseLong(fields[1]);
            difficulty = Integer.parseInt(fields[2]);
        } catch (NumberFormatException e) {
            return false;
        }
        long age = now() - issued;
        if (age < -30 || age > CHALLENGE_TTL.toSeconds() || difficulty < 1 || difficulty > 32) {
            return false;
        }
        return leadingZeroBits(sha256(challenge + ":" + nonce)) >= difficulty;
    }

    /** The cookie value that lets {@code subject} through for a while. */
    public String pass(String subject) {
        String payload = B64.encodeToString((subject + "|" + (now() + PASS_TTL.toSeconds())).getBytes(StandardCharsets.UTF_8));
        return payload + "." + sign("p", payload);
    }

    public boolean passValid(@Nullable String cookie, String subject) {
        if (cookie == null) {
            return false;
        }
        String[] fields = open("p", cookie);
        if (fields == null || fields.length != 2 || !fields[0].equals(subject)) {
            return false;
        }
        try {
            return Long.parseLong(fields[1]) >= now();
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private String @Nullable [] open(String purpose, String token) {
        if (token.length() > 512) {
            return null;
        }
        int dot = token.lastIndexOf('.');
        if (dot <= 0) {
            return null;
        }
        String payload = token.substring(0, dot);
        byte[] expected = sign("" + purpose, payload).getBytes(StandardCharsets.US_ASCII);
        if (!MessageDigest.isEqual(expected, token.substring(dot + 1).getBytes(StandardCharsets.US_ASCII))) {
            return null;
        }
        try {
            return new String(B64D.decode(payload), StandardCharsets.UTF_8).split("\\|", -1);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private String sign(String purpose, String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(purpose.getBytes(StandardCharsets.US_ASCII));
            mac.update((byte) 0);
            return B64.encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static int leadingZeroBits(byte[] hash) {
        int bits = 0;
        for (byte b : hash) {
            if (b == 0) {
                bits += 8;
                continue;
            }
            bits += Integer.numberOfLeadingZeros(b & 0xFF) - 24;
            break;
        }
        return bits;
    }

    private long now() {
        return clock.instant().getEpochSecond();
    }
}
