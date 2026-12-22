package com.waf.zerotrustgateway.gateway.bot;

import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.gateway.filter.GatewayAttributes;
import com.waf.zerotrustgateway.gateway.filter.SecurityEventFactory;
import com.waf.zerotrustgateway.gateway.filter.WafBlocking;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Bot defences, applied in every mode except OFF (they are access controls, not scores):
 * honeypot paths ban the client at once; requests without a User-Agent can be refused; and
 * configured paths require the proof-of-work challenge (in DETECT mode it is only logged).
 */
public final class BotFilter implements GlobalFilter, Ordered {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ChallengeService challenges;
    private final WafBlocking blocking;

    public BotFilter(ChallengeService challenges, WafBlocking blocking) {
        this.challenges = challenges;
        this.blocking = blocking;
    }

    @Override
    public int getOrder() {
        return WafStage.BOT.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        WafPolicy policy = GatewayAttributes.policy(exchange);
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.BLOCK);
        String subject = exchange.getAttribute(GatewayAttributes.SUBJECT);
        if (policy == null || subject == null || mode == WafMode.OFF || GatewayAttributes.allowlisted(exchange)) {
            return chain.filter(exchange);
        }
        WafPolicy.BotPolicy bot = policy.bot();
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getPath().pathWithinApplication().value();

        if (matchesAny(path, bot.honeypotPaths(), false)) {
            long seconds = Math.max(3600, policy.autoBan().banSeconds());
            blocking.banNow(exchange, seconds, "honeypot " + path);
            return blocking.reject(exchange, HttpStatus.FORBIDDEN, EngineRules.HONEYPOT.match("PATH", path), false);
        }
        String userAgent = request.getHeaders().getFirst(HttpHeaders.USER_AGENT);
        if (bot.blockEmptyUserAgent() && (userAgent == null || userAgent.isBlank())) {
            return blocking.reject(exchange, HttpStatus.FORBIDDEN, EngineRules.BOT_EMPTY_USER_AGENT.match("HEADERS:user-agent", ""), true);
        }
        if (!matchesAny(path, bot.challengePathPrefixes(), true)) {
            return chain.filter(exchange);
        }
        HttpCookie cookie = request.getCookies().getFirst(ChallengeService.COOKIE);
        if (challenges.passValid(cookie == null ? null : cookie.getValue(), subject)) {
            return chain.filter(exchange.mutate().request(withoutPassCookie(request)).build());
        }
        if (mode == WafMode.DETECT) {
            blocking.events().publish(SecurityEventFactory.create(exchange, mode, SecurityEvent.Action.DETECTED, 0,
                    0, 0, List.of(EngineRules.BOT_CHALLENGE_FAILED.match("REQUEST", "would be challenged"))));
            return chain.filter(exchange);
        }
        boolean page = (HttpMethod.GET.equals(request.getMethod()) || HttpMethod.HEAD.equals(request.getMethod()))
                && accepts(request, MediaType.TEXT_HTML);
        var match = EngineRules.BOT_CHALLENGE_FAILED.match("REQUEST", page ? "challenge served" : "no challenge pass");
        if (!page) {
            // An API call or form post without a pass: a browser would have been sent the page first.
            return blocking.reject(exchange, HttpStatus.FORBIDDEN, match, false);
        }
        blocking.events().publish(SecurityEventFactory.create(exchange, mode, SecurityEvent.Action.CHALLENGED,
                HttpStatus.FORBIDDEN.value(), match.score(), match.score(), List.of(match)));
        String returnTo = request.getURI().getRawPath()
                + (request.getURI().getRawQuery() == null ? "" : "?" + request.getURI().getRawQuery());
        return serve(exchange, challenges.issue(subject, bot.challengeDifficulty()), bot.challengeDifficulty(), returnTo);
    }

    private static Mono<Void> serve(ServerWebExchange exchange, String challenge, int difficulty, String returnTo) {
        ServerHttpResponse response = exchange.getResponse();
        String nonce = nonce();
        String requestId = exchange.getAttributeOrDefault(WafAttributes.REQUEST_ID, "");
        byte[] html = ChallengePage.html(challenge, difficulty, ChallengeEndpoint.safeReturn(returnTo), nonce, requestId)
                .getBytes(StandardCharsets.UTF_8);
        response.setStatusCode(HttpStatus.FORBIDDEN);
        HttpHeaders headers = response.getHeaders();
        headers.setContentType(new MediaType("text", "html", StandardCharsets.UTF_8));
        headers.setCacheControl("no-store");
        headers.set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-"
                + nonce + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "no-referrer");
        headers.setContentLength(html.length);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(html)));
    }

    static boolean matchesAny(String path, List<String> entries, boolean prefix) {
        for (String entry : entries) {
            String e = entry.length() > 1 && entry.endsWith("/") ? entry.substring(0, entry.length() - 1) : entry;
            if (path.equals(e) || (prefix && (e.equals("/") || path.startsWith(e + "/")))
                    || (!prefix && path.startsWith(e + "/"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean accepts(ServerHttpRequest request, MediaType type) {
        return request.getHeaders().getAccept().stream().anyMatch(a -> a.includes(type) && !a.isWildcardType());
    }

    /** The backend has no use for the pass cookie. */
    private static ServerHttpRequest withoutPassCookie(ServerHttpRequest request) {
        List<String> cookies = request.getHeaders().get(HttpHeaders.COOKIE);
        if (cookies == null) {
            return request;
        }
        return request.mutate().headers(h -> {
            h.remove(HttpHeaders.COOKIE);
            for (String header : cookies) {
                String kept = String.join("; ", java.util.Arrays.stream(header.split(";"))
                        .map(String::strip)
                        .filter(c -> !c.startsWith(ChallengeService.COOKIE + "="))
                        .toList());
                if (!kept.isEmpty()) {
                    h.add(HttpHeaders.COOKIE, kept);
                }
            }
        }).build();
    }

    private static String nonce() {
        byte[] bytes = new byte[18];
        RANDOM.nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
