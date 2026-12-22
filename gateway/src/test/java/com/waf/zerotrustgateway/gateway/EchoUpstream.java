package com.waf.zerotrustgateway.gateway;

import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

/**
 * A tiny backend that answers every request with the headers it received, one
 * {@code lower-case-name=value} per line (repeated headers joined with " | "), then the request
 * body as {@code @body=...} (newlines escaped as \n).
 */
final class EchoUpstream implements AutoCloseable {

    private final DisposableServer server;

    EchoUpstream() {
        server = HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .route(routes -> routes
                        // Responses a careless backend might send, for the response-protection tests.
                        .route(request -> request.uri().endsWith("/leak/card"), (request, response) -> response
                                .header("Content-Type", "application/json")
                                .header("Server", "Apache/2.4.1 (Unix)")
                                .header("X-Powered-By", "PHP/5.6")
                                .sendString(reactor.core.publisher.Mono.just(
                                        "{\"name\":\"Ann\",\"card\":\"4111 1111 1111 1111\"}"))
                                .then())
                        .route(request -> request.uri().endsWith("/leak/trace"), (request, response) -> response
                                .status(500)
                                .header("Content-Type", "text/plain")
                                .sendString(reactor.core.publisher.Mono.just("Error\njava.lang.IllegalStateException: boom\n"
                                        + "\tat com.shop.Orders.place(Orders.java:42)\n"))
                                .then())
                        .route(request -> true, (request, response) -> request.receive()
                        .aggregate().asString().defaultIfEmpty("")
                        .flatMap(requestBody -> {
                            Map<String, String> headers = new TreeMap<>();
                            request.requestHeaders().forEach(entry -> headers.merge(
                                    entry.getKey().toLowerCase(), entry.getValue(), (a, b) -> a + " | " + b));
                            String body = headers.entrySet().stream()
                                    .map(e -> e.getKey() + "=" + e.getValue())
                                    .collect(Collectors.joining("\n"))
                                    + "\n@body=" + requestBody.replace("\n", "\\n");
                            return response
                                    .header("X-Request-Id", "upstream-must-not-win")
                                    .sendString(reactor.core.publisher.Mono.just(body))
                                    .then();
                        })))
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
