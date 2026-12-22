package com.waf.zerotrustgateway.admin.config;

import com.waf.zerotrustgateway.admin.alerts.AlertService;
import com.waf.zerotrustgateway.admin.audit.AuditService;
import com.waf.zerotrustgateway.admin.events.EventService;
import com.waf.zerotrustgateway.admin.liveconfig.ConfigService;
import com.waf.zerotrustgateway.admin.security.AuthWebFilter;
import com.waf.zerotrustgateway.admin.security.ClientIp;
import com.waf.zerotrustgateway.admin.security.PasswordHasher;
import com.waf.zerotrustgateway.admin.security.SecretBox;
import com.waf.zerotrustgateway.admin.security.SecurityHeadersFilter;
import com.waf.zerotrustgateway.admin.security.SessionStore;
import com.waf.zerotrustgateway.admin.security.Totp;
import com.waf.zerotrustgateway.admin.user.BootstrapAdmin;
import com.waf.zerotrustgateway.admin.user.UserRepository;
import com.waf.zerotrustgateway.admin.web.SpaFallbackFilter;
import com.waf.zerotrustgateway.core.net.ClientIpResolver;
import com.waf.zerotrustgateway.core.net.TrustedProxies;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.web.reactive.function.client.WebClient;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AdminProperties.class)
class AdminConfiguration {

    private static final Logger log = LoggerFactory.getLogger(AdminConfiguration.class);

    @Bean
    ClientIp clientIp(AdminProperties properties) {
        return new ClientIp(new ClientIpResolver(TrustedProxies.of(properties.trustedProxies())));
    }

    @Bean
    PasswordHasher passwordHasher() {
        return new PasswordHasher();
    }

    @Bean
    Totp totp() {
        return new Totp(Clock.systemUTC());
    }

    @Bean
    SecretBox secretBox(AdminProperties properties) {
        return new SecretBox(secretKey(properties));
    }

    @Bean
    SessionStore sessionStore(ReactiveStringRedisTemplate redis, AdminProperties properties) {
        return new SessionStore(redis, properties);
    }

    @Bean
    AuthWebFilter authWebFilter(SessionStore sessions, AdminProperties properties) {
        return new AuthWebFilter(sessions, properties);
    }

    @Bean
    SecurityHeadersFilter securityHeadersFilter() {
        return new SecurityHeadersFilter();
    }

    @Bean
    SpaFallbackFilter spaFallbackFilter() {
        return new SpaFallbackFilter();
    }

    @Bean
    UserRepository userRepository(DatabaseClient db) {
        return new UserRepository(db);
    }

    /** Runs after Flyway has migrated the database. */
    @Bean
    ApplicationRunner adminStartup(UserRepository users, PasswordHasher hasher, AdminProperties properties,
            ConfigService configs, EventService events, AlertService alerts) {
        return args -> {
            alerts.start();
            BootstrapAdmin.run(users, hasher, properties);
            configs.startSync();
            events.start();
        };
    }

    @Bean
    AuditService auditService(DatabaseClient db) {
        return new AuditService(db);
    }

    @Bean(destroyMethod = "close")
    ConfigService configService(DatabaseClient db, ReactiveStringRedisTemplate redis) {
        return new ConfigService(db, redis);
    }

    @Bean(destroyMethod = "close")
    EventService eventService(DatabaseClient db, ReactiveStringRedisTemplate redis, AdminProperties properties,
            AlertService alerts) {
        return new EventService(db, redis, properties.eventsStream(), properties.eventsRetentionDays(), alerts::record);
    }

    @Bean(destroyMethod = "close")
    AlertService alertService(AdminProperties properties) {
        return new AlertService(properties.alerts(), WebClient.builder());
    }

    /** The configured key, or one kept in a file next to the app (created with owner-only permissions). */
    static byte[] secretKey(AdminProperties properties) {
        if (properties.secretKey() != null) {
            return Base64.getDecoder().decode(properties.secretKey());
        }
        Path file = Path.of(properties.secretKeyFile());
        try {
            if (Files.exists(file)) {
                return Base64.getDecoder().decode(Files.readString(file).strip());
            }
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            Files.writeString(file, Base64.getEncoder().encodeToString(key));
            try {
                Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // not a POSIX file system
            }
            log.warn("Generated the admin secret key in {}. Back it up (or set ADMIN_SECRET_KEY): without it, "
                    + "everyone must set up two-factor authentication again.", file.toAbsolutePath());
            return key;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read or create the admin secret key " + file, e);
        }
    }
}
