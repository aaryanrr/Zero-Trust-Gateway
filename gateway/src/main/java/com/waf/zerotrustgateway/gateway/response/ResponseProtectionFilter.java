package com.waf.zerotrustgateway.gateway.response;

import com.waf.zerotrustgateway.core.engine.EngineRules;
import com.waf.zerotrustgateway.core.engine.RuleMatch;
import com.waf.zerotrustgateway.core.WafAttributes;
import com.waf.zerotrustgateway.core.WafMode;
import com.waf.zerotrustgateway.core.event.SecurityEvent;
import com.waf.zerotrustgateway.core.pipeline.WafStage;
import com.waf.zerotrustgateway.core.response.DataLeakScanner;
import com.waf.zerotrustgateway.gateway.filter.GatewayAttributes;
import com.waf.zerotrustgateway.gateway.filter.SecurityEventFactory;
import com.waf.zerotrustgateway.gateway.event.SecurityEvents;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy;
import com.waf.zerotrustgateway.gateway.policy.WafPolicy.DataLeakAction;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Protects what goes back to the client: adds security headers the backend did not set, removes
 * headers that reveal the backend's software, and scans text responses for card numbers and
 * error output ({@link DataLeakScanner}). Leaks are logged, masked or replaced with a 502.
 *
 * <p>Only bodies up to {@code inspect-max-bytes} are scanned; larger and compressed responses
 * stream through untouched (buffering them would cost memory and latency for little gain).
 */
public final class ResponseProtectionFilter implements GlobalFilter, Ordered {

    private final SecurityEvents events;

    public ResponseProtectionFilter(SecurityEvents events) {
        this.events = events;
    }

    @Override
    public int getOrder() {
        return WafStage.RESPONSE.order();
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        WafPolicy policy = GatewayAttributes.policy(exchange);
        WafMode mode = exchange.getAttributeOrDefault(WafAttributes.MODE, WafMode.BLOCK);
        if (policy == null || mode == WafMode.OFF) {
            return chain.filter(exchange);
        }
        WafPolicy.ResponsePolicy rp = policy.response();
        ServerHttpResponse original = exchange.getResponse();
        boolean https = "https".equalsIgnoreCase(exchange.getRequest().getURI().getScheme())
                || "https".equalsIgnoreCase(exchange.getRequest().getHeaders().getFirst("X-Forwarded-Proto"));
        original.beforeCommit(() -> {
            HttpHeaders headers = original.getHeaders();
            for (String name : rp.removeHeaders()) {
                headers.remove(name);
            }
            if (rp.securityHeaders()) {
                setIfAbsent(headers, "X-Content-Type-Options", "nosniff");
                setIfAbsent(headers, "X-Frame-Options", "SAMEORIGIN");
                setIfAbsent(headers, "Referrer-Policy", "strict-origin-when-cross-origin");
                setIfAbsent(headers, "Permissions-Policy", "camera=(), microphone=(), geolocation=()");
                setIfAbsent(headers, "Cross-Origin-Opener-Policy", "same-origin");
                if (https) {
                    setIfAbsent(headers, "Strict-Transport-Security", "max-age=31536000; includeSubDomains");
                }
            }
            return Mono.empty();
        });
        if (rp.dataLeakAction() == DataLeakAction.OFF) {
            return chain.filter(exchange);
        }
        ServerHttpResponseDecorator decorated = new ServerHttpResponseDecorator(original) {
            @Override
            public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
                if (!inspectable(getHeaders())) {
                    return super.writeWith(body);
                }
                long declared = getHeaders().getContentLength();
                if (declared > rp.inspectMaxBytes()) {
                    return super.writeWith(body);
                }
                return super.writeWith(scanned(exchange, Flux.from(body), rp, mode, getDelegate()));
            }

            @Override
            public Mono<Void> writeAndFlushWith(Publisher<? extends Publisher<? extends DataBuffer>> body) {
                return super.writeAndFlushWith(body); // streaming (SSE etc.): not inspected
            }
        };
        return chain.filter(exchange.mutate().response(decorated).build());
    }

    /**
     * Holds buffers until the limit is passed or the body ends. If the whole body fits, it is
     * scanned (and masked or replaced); otherwise everything held is released unchanged and the
     * rest streams through.
     */
    private Flux<DataBuffer> scanned(ServerWebExchange exchange, Flux<? extends DataBuffer> body,
            WafPolicy.ResponsePolicy rp, WafMode mode, ServerHttpResponse response) {
        AtomicLong total = new AtomicLong();
        AtomicBoolean over = new AtomicBoolean();
        return body.<DataBuffer>map(b -> b)
                .windowUntil(b -> {
                    if (over.get() || total.addAndGet(b.readableByteCount()) > rp.inspectMaxBytes()) {
                        over.set(true);
                        return true;
                    }
                    return false;
                }, true)
                .index()
                .concatMap(indexed -> {
                    Flux<DataBuffer> window = indexed.getT2();
                    if (indexed.getT1() > 0) {
                        return window;
                    }
                    return window.collectList().flatMapMany(buffers -> {
                        if (over.get() || buffers.isEmpty()) {
                            return Flux.fromIterable(buffers);
                        }
                        DataBuffer joined = response.bufferFactory().join(buffers);
                        byte[] bytes = new byte[joined.readableByteCount()];
                        joined.read(bytes);
                        DataBufferUtils.release(joined);
                        return Flux.just(response.bufferFactory().wrap(inspect(exchange, bytes, rp, mode, response)));
                    });
                });
    }

    private byte[] inspect(ServerWebExchange exchange, byte[] bytes, WafPolicy.ResponsePolicy rp, WafMode mode,
            ServerHttpResponse response) {
        Charset charset = charset(response.getHeaders());
        String text = new String(bytes, charset);
        boolean mask = rp.dataLeakAction() == DataLeakAction.MASK && mode == WafMode.BLOCK;
        DataLeakScanner.Result result = DataLeakScanner.scan(text, mask);
        if (!result.found()) {
            return bytes;
        }
        List<RuleMatch> matches = result.findings().stream()
                .map(f -> EngineRules.RESPONSE_DATA_LEAK.match("RESPONSE_BODY", f.kind() + ": " + f.sample()))
                .distinct()
                .limit(5)
                .toList();
        boolean block = rp.dataLeakAction() == DataLeakAction.BLOCK && mode == WafMode.BLOCK;
        SecurityEvent.Action action = block ? SecurityEvent.Action.BLOCKED
                : mode == WafMode.DETECT ? SecurityEvent.Action.DETECTED : SecurityEvent.Action.LOGGED;
        int status = block ? HttpStatus.BAD_GATEWAY.value()
                : response.getStatusCode() == null ? 200 : response.getStatusCode().value();
        events.publish(SecurityEventFactory.create(exchange, mode, action, status, matches.get(0).score(),
                matches.get(0).score(), matches));
        byte[] out;
        if (block) {
            String requestId = exchange.getAttributeOrDefault(WafAttributes.REQUEST_ID, "");
            out = ("{\"error\":\"Bad Gateway\",\"message\":\"The response was withheld by the WAF\",\"requestId\":\""
                    + requestId + "\"}").getBytes(StandardCharsets.UTF_8);
            response.setStatusCode(HttpStatus.BAD_GATEWAY);
            response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
            response.getHeaders().remove(HttpHeaders.ETAG);
        } else if (result.changed()) {
            out = result.masked().getBytes(charset);
        } else {
            return bytes;
        }
        response.getHeaders().setContentLength(out.length);
        return out;
    }

    private static boolean inspectable(HttpHeaders headers) {
        String encoding = headers.getFirst(HttpHeaders.CONTENT_ENCODING);
        if (encoding != null && !encoding.equalsIgnoreCase("identity")) {
            return false;
        }
        MediaType type = headers.getContentType();
        if (type == null) {
            return false;
        }
        String sub = type.getSubtype().toLowerCase();
        return type.getType().equalsIgnoreCase("text") || sub.equals("json") || sub.endsWith("+json")
                || sub.equals("xml") || sub.endsWith("+xml") || sub.equals("javascript") || sub.equals("x-www-form-urlencoded");
    }

    private static Charset charset(HttpHeaders headers) {
        MediaType type = headers.getContentType();
        @Nullable Charset charset = type == null ? null : type.getCharset();
        return charset == null ? StandardCharsets.UTF_8 : charset;
    }

    private static void setIfAbsent(HttpHeaders headers, String name, String value) {
        if (!headers.containsHeader(name)) {
            headers.set(name, value);
        }
    }
}
