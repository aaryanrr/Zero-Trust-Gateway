package com.waf.zerotrustgateway.admin.security;

import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import java.net.InetSocketAddress;
import org.springframework.web.server.ServerWebExchange;

/** The real client address of an admin request (nginx in front, as for the gateway). */
public final class ClientIp {

    private final ClientIpResolver resolver;

    public ClientIp(ClientIpResolver resolver) {
        this.resolver = resolver;
    }

    public String of(ServerWebExchange exchange) {
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        if (remote == null || remote.getAddress() == null) {
            return "unknown";
        }
        return resolver.resolve(remote.getAddress(), exchange.getRequest().getHeaders().getOrEmpty("X-Forwarded-For"))
                .addressText();
    }
}
