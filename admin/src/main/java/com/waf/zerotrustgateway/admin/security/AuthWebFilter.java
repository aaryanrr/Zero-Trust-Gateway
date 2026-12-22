package com.waf.zerotrustgateway.admin.security;

import com.waf.zerotrustgateway.admin.config.AdminProperties;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.springframework.core.Ordered;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Guards {@code /api/**}: a valid session cookie, the right sign-in stage, a CSRF token on every
 * write, and an Origin check against cross-site requests. Everything else (the UI's static files)
 * is public.
 */
public final class AuthWebFilter implements WebFilter, Ordered {

    public static final String SESSION_ATTR = "admin.session";
    public static final String TOKEN_ATTR = "admin.sessionToken";
    public static final String CSRF_HEADER = "X-CSRF-Token";

    private static final Set<String> PUBLIC = Set.of("/api/auth/login", "/api/health");
    private static final Set<String> PRE_AUTH = Set.of("/api/auth/totp", "/api/auth/totp/setup", "/api/auth/logout",
            "/api/auth/me");
    private static final Set<String> PASSWORD_CHANGE_ALLOWED = Set.of("/api/auth/me", "/api/auth/password",
            "/api/auth/logout");

    private final SessionStore sessions;
    private final AdminProperties properties;

    public AuthWebFilter(SessionStore sessions, AdminProperties properties) {
        this.sessions = sessions;
        this.properties = properties;
    }

    public String cookieName() {
        // The __Host- prefix makes browsers refuse the cookie unless it is Secure, host-only and Path=/.
        return properties.cookieSecure() ? "__Host-waf_admin" : "waf_admin";
    }

    @Override
    public int getOrder() {
        return -100;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getPath().pathWithinApplication().value();
        if (!path.startsWith("/api/")) {
            return chain.filter(exchange);
        }
        boolean unsafe = !(HttpMethod.GET.equals(request.getMethod()) || HttpMethod.HEAD.equals(request.getMethod())
                || HttpMethod.OPTIONS.equals(request.getMethod()));
        if (unsafe && !sameOrigin(request)) {
            return deny(exchange, HttpStatus.FORBIDDEN, "Cross-origin request refused");
        }
        boolean hasBody = request.getHeaders().getContentLength() > 0
                || request.getHeaders().containsHeader(HttpHeaders.TRANSFER_ENCODING);
        if (unsafe && hasBody && !isJson(request)) {
            // Forms can be posted cross-site without a preflight; JSON cannot.
            return deny(exchange, HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Requests must be JSON");
        }
        if (PUBLIC.contains(path)) {
            return chain.filter(exchange);
        }
        HttpCookie cookie = request.getCookies().getFirst(cookieName());
        if (cookie == null) {
            return deny(exchange, HttpStatus.UNAUTHORIZED, "Not signed in");
        }
        String token = cookie.getValue();
        // Optional, so an empty Mono<Void> from a successful chain is not mistaken for "no session".
        return sessions.find(token).map(Optional::of).defaultIfEmpty(Optional.empty())
                .flatMap(found -> {
                    if (found.isEmpty()) {
                        return deny(exchange, HttpStatus.UNAUTHORIZED, "Session expired");
                    }
                    AdminSession session = found.get();
                    boolean authenticated = session.stage() == AdminSession.Stage.AUTHENTICATED;
                    if (!authenticated && !PRE_AUTH.contains(path)) {
                        return deny(exchange, HttpStatus.UNAUTHORIZED, "Sign-in not complete");
                    }
                    if (authenticated && session.mustChangePassword() && !PASSWORD_CHANGE_ALLOWED.contains(path)) {
                        return deny(exchange, HttpStatus.FORBIDDEN, "Password change required");
                    }
                    if (unsafe && !csrfMatches(request.getHeaders().getFirst(CSRF_HEADER), session.csrfToken())) {
                        return deny(exchange, HttpStatus.FORBIDDEN, "Missing or invalid CSRF token");
                    }
                    exchange.getAttributes().put(SESSION_ATTR, session);
                    exchange.getAttributes().put(TOKEN_ATTR, token);
                    return sessions.touch(token, session).onErrorResume(e -> Mono.empty()).then(chain.filter(exchange));
                });
    }

    private boolean sameOrigin(ServerHttpRequest request) {
        HttpHeaders headers = request.getHeaders();
        String fetchSite = headers.getFirst("Sec-Fetch-Site");
        if (fetchSite != null && fetchSite.equals("cross-site")) {
            return false;
        }
        String origin = headers.getFirst(HttpHeaders.ORIGIN);
        if (origin == null) {
            return true; // non-browser clients; the CSRF token still applies
        }
        if (properties.allowedOrigins().contains(origin)) {
            return true;
        }
        String host = headers.getFirst("X-Forwarded-Host");
        if (host == null) {
            host = headers.getFirst(HttpHeaders.HOST);
        }
        try {
            URI uri = URI.create(origin);
            String originHost = uri.getPort() < 0 ? uri.getHost() : uri.getHost() + ":" + uri.getPort();
            return host != null && (host.equalsIgnoreCase(originHost) || stripDefaultPort(host).equalsIgnoreCase(uri.getHost()));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String stripDefaultPort(String host) {
        return host.replaceFirst(":(80|443)$", "");
    }

    private static boolean isJson(ServerHttpRequest request) {
        MediaType type = request.getHeaders().getContentType();
        return type != null && (type.isCompatibleWith(MediaType.APPLICATION_JSON) || type.getSubtype().endsWith("+json"));
    }

    private static boolean csrfMatches(@Nullable String sent, String expected) {
        return sent != null && MessageDigest.isEqual(sent.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8));
    }

    static Mono<Void> deny(ServerWebExchange exchange, HttpStatus status, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body = ("{\"error\":\"" + message + "\"}").getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }
}
