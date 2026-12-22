package com.waf.zerotrustgateway.admin;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * PostgreSQL and Redis for integration tests: local servers if they are running (database
 * {@code waf_test}, Redis database 14, both wiped first), else Testcontainers, else skipped.
 */
final class TestInfra {

    private static Boolean available;
    private static String pgHost;
    private static int pgPort;
    private static String pgDb;
    private static String pgUser;
    private static String pgPassword;
    private static String redisHost;
    private static int redisPort;
    private static String redisPassword;

    private TestInfra() {
    }

    static synchronized boolean available() {
        if (available != null) {
            return available;
        }
        // The compose services' ports first (docker-compose.yml), then the standard ones.
        int localPgPort = firstReachable(envPort("POSTGRES_PORT", 28432), 28432, 5432);
        int localRedisPort = firstReachable(envPort("REDIS_PORT", 28479), 28479, 6379);
        boolean localPg = localPgPort > 0;
        boolean localRedis = localRedisPort > 0;
        boolean docker = dockerAvailable();
        if (localPg) {
            pgHost = "localhost";
            pgPort = localPgPort;
            pgDb = System.getenv().getOrDefault("POSTGRES_TEST_DB", "waf_test");
            pgUser = System.getenv().getOrDefault("POSTGRES_USER", "waf");
            pgPassword = System.getenv().getOrDefault("POSTGRES_PASSWORD", "waf-dev-password");
            try (Connection c = DriverManager.getConnection(jdbcUrl(), pgUser, pgPassword);
                    Statement s = c.createStatement()) {
                s.execute("DROP SCHEMA public CASCADE");
                s.execute("CREATE SCHEMA public");
            } catch (Exception e) {
                localPg = false;
            }
        }
        if (!localPg && docker) {
            PostgreSQLContainer pg = new PostgreSQLContainer("postgres:17-alpine");
            pg.start();
            pgHost = pg.getHost();
            pgPort = pg.getFirstMappedPort();
            pgDb = pg.getDatabaseName();
            pgUser = pg.getUsername();
            pgPassword = pg.getPassword();
            localPg = true;
        }
        if (localRedis) {
            redisHost = "localhost";
            redisPort = localRedisPort;
            redisPassword = System.getenv().getOrDefault("REDIS_PASSWORD", "waf-dev-redis-password");
        } else if (docker) {
            GenericContainer<?> redis = new GenericContainer<>("redis:7.4-alpine")
                    .withCommand("redis-server", "--requirepass", "test-password").withExposedPorts(6379);
            redis.start();
            redisHost = redis.getHost();
            redisPort = redis.getMappedPort(6379);
            redisPassword = "test-password";
            localRedis = true;
        }
        available = localPg && localRedis;
        return available;
    }

    private static int envPort(String name, int fallback) {
        try {
            return Integer.parseInt(System.getenv().getOrDefault(name, String.valueOf(fallback)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static int firstReachable(int... ports) {
        for (int port : ports) {
            if (reachable("localhost", port)) {
                return port;
            }
        }
        return 0;
    }

    static void register(DynamicPropertyRegistry registry) {
        available();
        String hostPort = pgHost + ":" + pgPort + "/" + pgDb;
        registry.add("spring.r2dbc.url", () -> "r2dbc:postgresql://" + hostPort);
        registry.add("spring.r2dbc.username", () -> pgUser);
        registry.add("spring.r2dbc.password", () -> pgPassword);
        registry.add("spring.flyway.url", TestInfra::jdbcUrl);
        registry.add("spring.flyway.user", () -> pgUser);
        registry.add("spring.flyway.password", () -> pgPassword);
        registry.add("spring.data.redis.host", () -> redisHost);
        registry.add("spring.data.redis.port", () -> redisPort);
        registry.add("spring.data.redis.password", () -> redisPassword);
        registry.add("spring.data.redis.database", () -> 14);
        registry.add("management.server.port", () -> "0");
    }

    private static String jdbcUrl() {
        return "jdbc:postgresql://" + pgHost + ":" + pgPort + "/" + pgDb;
    }

    private static boolean reachable(String host, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 300);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean dockerAvailable() {
        try {
            return DockerClientFactory.instance().isDockerAvailable();
        } catch (Throwable e) {
            return false;
        }
    }
}
