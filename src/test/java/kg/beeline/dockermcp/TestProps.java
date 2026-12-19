package kg.beeline.dockermcp;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;

final class TestProps {

    static final String TOKEN = "test-token-0123456789abcdef0123456789";
    static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);
    static final String ADMIN_USER = "admin";
    static final String ADMIN_PASSWORD = "admin-password-123";

    private TestProps() {
    }

    static DockerMcpProperties props(Path dataDir, String pattern) {
        return props(dataDir, pattern, null);
    }

    static DockerMcpProperties props(Path dataDir, String pattern, String socksProxy) {
        return props(dataDir, pattern, socksProxy, Duration.ofMinutes(3));
    }

    static DockerMcpProperties props(Path dataDir, String pattern, String socksProxy, Duration idleTimeout) {
        return new DockerMcpProperties(TOKEN, KEY, dataDir, new DockerMcpProperties.Admin(ADMIN_USER, ADMIN_PASSWORD),
                pattern, 200, 2000, 200_000, Duration.ofSeconds(5), Duration.ofSeconds(10), socksProxy, idleTimeout);
    }
}
