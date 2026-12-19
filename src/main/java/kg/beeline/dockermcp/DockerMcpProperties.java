package kg.beeline.dockermcp;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * @param authToken            Bearer token MCP clients (Claude) must send to /mcp. At least 32 characters.
 * @param encryptionKey        Base64 of 32 random bytes; encrypts the stored SSH passwords (AES-256-GCM).
 * @param dataDir              Where servers.json is kept.
 * @param admin                Login for the admin UI. Never give these to an MCP client.
 * @param containerNamePattern Only containers whose name matches this regex are visible, on every server.
 * @param sshSocksProxy        Optional "host:port" of a SOCKS5 proxy all SSH connections go through
 *                             (e.g. an `ssh -D 1080` tunnel). Hostnames are resolved by the proxy.
 * @param sshIdleTimeout       The one SSH connection kept per server is closed after this long without use.
 */
@ConfigurationProperties("docker-mcp")
public record DockerMcpProperties(
        String authToken,
        String encryptionKey,
        @DefaultValue("./data") Path dataDir,
        Admin admin,
        @DefaultValue(".*") String containerNamePattern,
        @DefaultValue("200") int defaultTailLines,
        @DefaultValue("2000") int maxTailLines,
        @DefaultValue("200000") int maxLogChars,
        @DefaultValue("10s") Duration sshConnectTimeout,
        @DefaultValue("30s") Duration sshCommandTimeout,
        String sshSocksProxy,
        @DefaultValue("3m") Duration sshIdleTimeout) {

    static final int MIN_TOKEN_LENGTH = 32;
    static final int MIN_ADMIN_PASSWORD_LENGTH = 12;

    public record Admin(String username, String password) {
    }

    public record HostPort(String host, int port) {

        static HostPort parse(String value) {
            int colon = value.lastIndexOf(':');
            if (colon <= 0 || colon == value.length() - 1) {
                throw new IllegalStateException("docker-mcp.ssh-socks-proxy must be host:port, got '" + value + "'");
            }
            String host = value.substring(0, colon).replaceAll("^\\[|]$", "");
            int port;
            try {
                port = Integer.parseInt(value.substring(colon + 1));
            } catch (NumberFormatException e) {
                port = -1;
            }
            if (port < 1 || port > 65535 || !ServerEntry.HOST.matcher(host).matches()) {
                throw new IllegalStateException("docker-mcp.ssh-socks-proxy must be host:port, got '" + value + "'");
            }
            return new HostPort(host, port);
        }

        @Override
        public String toString() {
            return host + ":" + port;
        }
    }

    /** The SOCKS proxy for SSH, or null for direct connections. */
    HostPort socksProxy() {
        return sshSocksProxy == null || sshSocksProxy.isBlank() ? null : HostPort.parse(sshSocksProxy.strip());
    }

    public DockerMcpProperties {
        if (authToken == null || authToken.strip().length() < MIN_TOKEN_LENGTH) {
            throw new IllegalStateException("docker-mcp.auth-token (env MCP_AUTH_TOKEN) must be at least "
                    + MIN_TOKEN_LENGTH + " characters; generate one with: openssl rand -hex 32");
        }
        authToken = authToken.strip();
        if (decodeKey(encryptionKey) == null) {
            throw new IllegalStateException("docker-mcp.encryption-key (env MCP_ENCRYPTION_KEY) must be base64 of "
                    + "32 bytes; generate one with: openssl rand -base64 32");
        }
        if (admin == null || admin.username() == null || admin.username().isBlank()
                || admin.password() == null || admin.password().length() < MIN_ADMIN_PASSWORD_LENGTH) {
            throw new IllegalStateException("docker-mcp.admin.username / docker-mcp.admin.password (env ADMIN_USERNAME, "
                    + "ADMIN_PASSWORD) must be set; the password needs at least " + MIN_ADMIN_PASSWORD_LENGTH
                    + " characters");
        }
        if (admin.password().equals(authToken)) {
            throw new IllegalStateException("the admin password must differ from the MCP auth token");
        }
        try {
            Pattern.compile(containerNamePattern);
        } catch (PatternSyntaxException e) {
            throw new IllegalStateException("docker-mcp.container-name-pattern is not a valid regex: " + e.getMessage());
        }
        if (defaultTailLines < 1 || maxTailLines < defaultTailLines) {
            throw new IllegalStateException("need 1 <= docker-mcp.default-tail-lines <= docker-mcp.max-tail-lines");
        }
        if (sshIdleTimeout == null || sshIdleTimeout.isNegative() || sshIdleTimeout.isZero()) {
            throw new IllegalStateException("docker-mcp.ssh-idle-timeout must be positive");
        }
        if (sshSocksProxy != null && !sshSocksProxy.isBlank()) {
            HostPort.parse(sshSocksProxy.strip());
        }
    }

    byte[] encryptionKeyBytes() {
        return decodeKey(encryptionKey);
    }

    Pattern compiledNamePattern() {
        return Pattern.compile(containerNamePattern);
    }

    private static byte[] decodeKey(String b64) {
        if (b64 == null) {
            return null;
        }
        try {
            byte[] key = Base64.getDecoder().decode(b64.strip());
            return key.length == 32 ? key : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
