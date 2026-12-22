package com.waf.zerotrustgateway.gateway.bot;

import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import com.waf.zerotrustgateway.core.net.ClientKeys;
import com.waf.zerotrustgateway.core.net.ResolvedClient;
import com.waf.zerotrustgateway.gateway.event.SecurityEvents;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.util.MultiValueMap;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Receives solved challenges at {@value ChallengeService#ENDPOINT}. A web filter rather than a
 * gateway route, so it works whatever routes are configured.
 */
public final class ChallengeEndpoint implements WebFilter, Ordered {

    private final ChallengeService challenges;
    private final ClientIpResolver resolver;
    private final int ipv6Prefix;
    private final SecurityEvents events;

    public ChallengeEndpoint(ChallengeService challenges, ClientIpResolver resolver, int ipv6Prefix, SecurityEvents events) {
        this.challenges = challenges;
        this.resolver = resolver;
        this.ipv6Prefix = ipv6Prefix;
        this.events = events;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 100;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!exchange.getRequest().getPath().pathWithinApplication().value().equals(ChallengeService.ENDPOINT)) {
            return chain.filter(exchange);
        }
        if (!HttpMethod.POST.equals(exchange.getRequest().getMethod())) {
            exchange.getResponse().setStatusCode(HttpStatus.METHOD_NOT_ALLOWED);
            return exchange.getResponse().setComplete();
        }
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        ResolvedClient client = remote == null || remote.getAddress() == null ? null
                : resolver.resolve(remote.getAddress(), forwardedFor(exchange));
        if (client == null) {
            exchange.getResponse().setStatusCode(HttpStatus.BAD_REQUEST);
            return exchange.getResponse().setComplete();
        }
        String subject = ClientKeys.subject(client.address(), ipv6Prefix);
        return exchange.getFormData().flatMap(form -> {
            String challenge = first(form, "challenge");
            String nonce = first(form, "nonce");
            String returnTo = safeReturn(first(form, "return"));
            ServerHttpResponse response = exchange.getResponse();
            if (!challenges.verify(challenge, nonce, subject)) {
                var match = EngineRules.BOT_CHALLENGE_FAILED.match("REQUEST", "invalid or expired solution");
                events.publish(new SecurityEvent(java.time.Instant.now().toString(), "", client.address().getHostAddress(),
                        null, null, "POST", ChallengeService.ENDPOINT, exchange.getRequest().getHeaders().getFirst("Host"),
                        exchange.getRequest().getHeaders().getFirst(HttpHeaders.USER_AGENT), null, WafMode.BLOCK,
                        SecurityEvent.Action.BLOCKED, 403, match.score(), match.score(),
                        List.of(SecurityEvent.Match.of(match))));
                byte[] body = ChallengePage.failed("").getBytes(StandardCharsets.UTF_8);
                response.setStatusCode(HttpStatus.FORBIDDEN);
                response.getHeaders().setContentType(new MediaType("text", "html", StandardCharsets.UTF_8));
                response.getHeaders().setCacheControl("no-store");
                return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
            }
            boolean https = "https".equalsIgnoreCase(exchange.getRequest().getURI().getScheme())
                    || "https".equalsIgnoreCase(exchange.getRequest().getHeaders().getFirst("X-Forwarded-Proto"));
            response.addCookie(ResponseCookie.from(ChallengeService.COOKIE, challenges.pass(subject))
                    .httpOnly(true).secure(https).sameSite("Lax").path("/")
                    .maxAge(Duration.ofSeconds(ChallengeService.PASS_TTL.toSeconds())).build());
            response.setStatusCode(HttpStatus.SEE_OTHER);
            response.getHeaders().set(HttpHeaders.LOCATION, returnTo);
            response.getHeaders().setCacheControl("no-store");
            return response.setComplete();
        });
    }

    /** Only same-site paths: never an absolute or protocol-relative URL (open redirect). */
    static String safeReturn(String value) {
        if (value == null || value.length() > 2048 || !value.startsWith("/") || value.startsWith("//")
                || value.contains("\\") || value.chars().anyMatch(c -> c < 0x20 || c == 0x7f)) {
            return "/";
        }
        return value;
    }

    private static List<String> forwardedFor(ServerWebExchange exchange) {
        List<String> values = exchange.getRequest().getHeaders().get("X-Forwarded-For");
        return values == null ? List.of() : values;
    }

    private static String first(MultiValueMap<String, String> form, String name) {
        String value = form.getFirst(name);
        return value == null ? "" : value;
    }
}
