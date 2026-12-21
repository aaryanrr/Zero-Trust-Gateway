package com.waf.zerotrustgateway.gateway;

import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

/**
 * A tiny backend that answers every request with the headers it received, one
 * {@code lower-case-name=value} per line (repeated headers joined with " | ").
 */
final class EchoUpstream implements AutoCloseable {

    private final DisposableServer server;

    EchoUpstream() {
        server = HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(routes -> routes.route(request -> true, (request, response) -> {
                    Map<String, String> headers = new TreeMap<>();
                    request.requestHeaders().forEach(entry -> headers.merge(
                            entry.getKey().toLowerCase(), entry.getValue(), (a, b) -> a + " | " + b));
                    String body = headers.entrySet().stream()
                            .map(e -> e.getKey() + "=" + e.getValue())
                            .collect(Collectors.joining("\n"));
                    return response
                            .header("X-Request-Id", "upstream-must-not-win")
                            .sendString(reactor.core.publisher.Mono.just(body));
                }))
                .bindNow();
    }

    String uri() {
        return "http://127.0.0.1:" + server.port();
    }

    static Map<String, String> parse(String body) {
        Map<String, String> headers = new TreeMap<>();
        for (String line : body.split("\n")) {
            int eq = line.indexOf('=');
            if (eq > 0) {
                headers.put(line.substring(0, eq), line.substring(eq + 1));
            }
        }
        return headers;
    }

    @Override
    public void close() {
        server.disposeNow();
    }
}
