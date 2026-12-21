package com.waf.zerotrustgateway.gateway.filter;

import com.waf.zerotrustgateway.core.WafAttributes;
import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Responses the WAF sends itself. They name no rule: telling an attacker which rule fired helps
 * them tune a bypass. The request id lets an operator find the full event.
 */
final class WafResponses {

    private WafResponses() {
    }

    static Mono<Void> reject(ServerWebExchange exchange, HttpStatus status) {
        ServerHttpResponse response = exchange.getResponse();
        if (response.isCommitted()) {
            return Mono.empty();
        }
        String requestId = exchange.getAttributeOrDefault(WafAttributes.REQUEST_ID, "");
        String message = status == HttpStatus.FORBIDDEN ? "Request blocked by WAF" : status.getReasonPhrase();
        // requestId is generated or validated against [A-Za-z0-9._:-], so it needs no JSON escaping.
        String body = "{\"error\":\"" + status.getReasonPhrase() + "\",\"message\":\"" + message
                + "\",\"requestId\":\"" + requestId + "\"}";
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setCacheControl("no-store");
        response.getHeaders().set("X-Content-Type-Options", "nosniff");
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        response.getHeaders().setContentLength(bytes.length);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }
}
