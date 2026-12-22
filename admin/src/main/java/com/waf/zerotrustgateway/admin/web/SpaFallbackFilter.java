package com.waf.zerotrustgateway.admin.web;

import org.springframework.core.Ordered;
import org.springframework.http.HttpMethod;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/** Serves index.html for the UI's client-side routes (e.g. {@code /events/42}). */
public final class SpaFallbackFilter implements WebFilter, Ordered {

    @Override
    public int getOrder() {
        return -50;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        boolean page = HttpMethod.GET.equals(exchange.getRequest().getMethod())
                && !path.startsWith("/api/") && !path.startsWith("/assets/") && !path.startsWith("/actuator") && !path.equals("/")
                && !path.substring(path.lastIndexOf('/') + 1).contains(".");
        if (page) {
            return chain.filter(exchange.mutate().request(exchange.getRequest().mutate().path("/index.html").build()).build());
        }
        if (path.equals("/")) {
            return chain.filter(exchange.mutate().request(exchange.getRequest().mutate().path("/index.html").build()).build());
        }
        return chain.filter(exchange);
    }
}
