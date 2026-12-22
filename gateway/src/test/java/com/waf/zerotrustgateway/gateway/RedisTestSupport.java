package com.waf.zerotrustgateway.gateway;

import java.net.InetSocketAddress;
import java.net.Socket;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;

/**
 * Finds a Redis for integration tests: a local one (the compose port 28479, or 6379) (password from REDIS_PASSWORD or the
 * dev default), else a Testcontainers one if Docker is available, else the test is skipped.
 */
final class RedisTestSupport {

    private static String host;
    private static int port;
    private static String password;

    private RedisTestSupport() {
    }

    /** For {@code @EnabledIf("com.waf.zerotrustgateway.gateway.RedisTestSupport#available")}. */
    static synchronized boolean available() {
        if (host == null) {
            String envHost = System.getenv().getOrDefault("REDIS_HOST", "localhost");
            int localPort = 0;
            for (int candidate : new int[] {envPort(), 28479, 6379}) {
                if (reachable(envHost, candidate)) {
                    localPort = candidate;
                    break;
                }
            }
            if (localPort > 0) {
                host = envHost;
                port = localPort;
                password = System.getenv().getOrDefault("REDIS_PASSWORD", "waf-dev-redis-password");
            } else if (dockerAvailable()) {
                GenericContainer<?> redis = new GenericContainer<>("redis:7.4-alpine")
                        .withCommand("redis-server", "--requirepass", "test-password")
                        .withExposedPorts(6379);
                redis.start();
                host = redis.getHost();
                port = redis.getMappedPort(6379);
                password = "test-password";
            } else {
                host = "";
            }
        }
        return !host.isEmpty();
    }

    private static int envPort() {
        try {
            return Integer.parseInt(System.getenv().getOrDefault("REDIS_PORT", "28479"));
        } catch (NumberFormatException e) {
            return 28479;
        }
    }

    static void register(DynamicPropertyRegistry registry) {
        available();
        registry.add("spring.data.redis.host", () -> host);
        registry.add("spring.data.redis.port", () -> port);
        registry.add("spring.data.redis.password", () -> password);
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
