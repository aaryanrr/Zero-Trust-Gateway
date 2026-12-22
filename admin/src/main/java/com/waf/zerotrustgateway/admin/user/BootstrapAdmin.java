package com.waf.zerotrustgateway.admin.user;

import com.waf.zerotrustgateway.admin.config.AdminProperties;
import com.waf.zerotrustgateway.admin.security.PasswordHasher;
import com.waf.zerotrustgateway.admin.security.Role;
import com.waf.zerotrustgateway.admin.security.SessionStore;
import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Creates the first {@code admin} account when there are no users. */
public final class BootstrapAdmin {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdmin.class);

    private BootstrapAdmin() {
    }

    public static void run(UserRepository users, PasswordHasher hasher, AdminProperties properties) {
        Long count = users.count().block(Duration.ofSeconds(30));
        if (count != null && count > 0) {
            return;
        }
        String password = properties.initialAdminPassword();
        boolean generated = password == null;
        if (generated) {
            password = SessionStore.randomToken().substring(0, 24);
        }
        String violation = PasswordHasher.policyViolation(password, "admin");
        if (violation != null) {
            throw new IllegalStateException("ADMIN_INITIAL_PASSWORD: " + violation);
        }
        users.insert("admin", hasher.hash(password), Role.ADMIN, true).block(Duration.ofSeconds(30));
        if (generated) {
            log.warn("""

                    ============================================================
                     Created the first admin account.
                       username: admin
                       password: {}
                     You must change it and set up two-factor authentication
                     at first sign-in. This password is not shown again.
                    ============================================================""", password);
        } else {
            log.warn("Created the first admin account 'admin' with ADMIN_INITIAL_PASSWORD; change it at first sign-in");
        }
    }
}
