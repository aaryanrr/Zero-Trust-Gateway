package com.waf.zerotrustgateway.admin.api;

import com.waf.zerotrustgateway.admin.security.AdminSession;
import com.waf.zerotrustgateway.admin.security.AuthWebFilter;
import com.waf.zerotrustgateway.admin.security.Role;
import org.springframework.web.server.ServerWebExchange;

/** The signed-in user of a request, as checked by {@link AuthWebFilter}. */
public final class Auth {

    private Auth() {
    }

    public static AdminSession session(ServerWebExchange exchange) {
        AdminSession session = exchange.getAttribute(AuthWebFilter.SESSION_ATTR);
        if (session == null) {
            throw new ApiException(org.springframework.http.HttpStatus.UNAUTHORIZED, "Not signed in");
        }
        return session;
    }

    public static AdminSession require(ServerWebExchange exchange, Role role) {
        AdminSession session = session(exchange);
        if (session.stage() != AdminSession.Stage.AUTHENTICATED || !session.role().includes(role)) {
            throw ApiException.forbidden("Requires role " + role);
        }
        return session;
    }
}
