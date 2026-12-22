package com.waf.zerotrustgateway.gateway.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.waf.zerotrustgateway.gateway.config.WafProperties;
import java.net.MalformedURLException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Verifies bearer tokens for one route: signature (JWKS or shared secret, with a fixed list of
 * algorithms, so "none" and algorithm-confusion tricks fail), expiry, not-before, and optionally
 * issuer and audience.
 */
public final class JwtValidator {

    private static final Set<JWSAlgorithm> ASYMMETRIC = Set.of(JWSAlgorithm.RS256, JWSAlgorithm.RS384,
            JWSAlgorithm.RS512, JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512, JWSAlgorithm.ES256,
            JWSAlgorithm.ES384, JWSAlgorithm.ES512, JWSAlgorithm.EdDSA);
    private static final Set<JWSAlgorithm> HMAC = Set.of(JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512);

    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    private final List<String> excludePaths;

    public record Verified(String subject, @Nullable String scope) {
    }

    public JwtValidator(WafProperties.Jwt config) {
        JWKSource<SecurityContext> source;
        Set<JWSAlgorithm> algorithms;
        if (config.jwksUri() != null && !config.jwksUri().isBlank()) {
            try {
                source = JWKSourceBuilder.<SecurityContext>create(URI.create(config.jwksUri()).toURL()).retrying(true).build();
            } catch (MalformedURLException | IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid jwks-uri " + config.jwksUri(), e);
            }
            algorithms = ASYMMETRIC;
        } else if (config.secret() != null && config.secret().length() >= 32) {
            source = new ImmutableSecret<>(config.secret().getBytes(StandardCharsets.UTF_8));
            algorithms = HMAC;
        } else {
            throw new IllegalArgumentException("JWT validation needs jwks-uri or a secret of at least 32 characters");
        }
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(algorithms, source));
        JWTClaimsSet.Builder exact = new JWTClaimsSet.Builder();
        if (config.issuer() != null && !config.issuer().isBlank()) {
            exact.issuer(config.issuer());
        }
        Set<String> audience = config.audience() == null || config.audience().isBlank() ? null : Set.of(config.audience());
        DefaultJWTClaimsVerifier<SecurityContext> claims = new DefaultJWTClaimsVerifier<>(audience, exact.build(),
                new HashSet<>(List.of("exp", "sub")), null);
        claims.setMaxClockSkew((int) config.clockSkew().toSeconds());
        processor.setJWTClaimsSetVerifier(claims);
        this.excludePaths = config.excludePaths();
    }

    public boolean excluded(String path) {
        for (String p : excludePaths) {
            String prefix = p.length() > 1 && p.endsWith("/") ? p.substring(0, p.length() - 1) : p;
            if (path.equals(prefix) || path.startsWith(prefix + "/")) {
                return true;
            }
        }
        return false;
    }

    /** Verifies the token (may fetch the JWKS: call off the event loop). */
    public Verified verify(String token) throws InvalidToken {
        try {
            JWTClaimsSet claims = processor.process(token, null);
            Object scope = claims.getClaim("scope");
            if (scope == null) {
                scope = claims.getClaim("scp");
            }
            String scopes = scope instanceof List<?> l ? String.join(" ", l.stream().map(String::valueOf).toList())
                    : scope == null ? null : String.valueOf(scope);
            return new Verified(claims.getSubject(), scopes);
        } catch (ParseException e) {
            throw new InvalidToken("malformed token");
        } catch (BadJOSEException e) {
            throw new InvalidToken(e.getMessage());
        } catch (JOSEException e) {
            throw new InvalidToken("cannot verify: " + e.getMessage());
        }
    }

    public static final class InvalidToken extends Exception {
        public InvalidToken(String message) {
            super(message == null ? "invalid token" : message.length() > 120 ? message.substring(0, 120) : message);
        }
    }
}
