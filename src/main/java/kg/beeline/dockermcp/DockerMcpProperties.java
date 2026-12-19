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
        @DefaultValue("30s") Duration sshCommandTimeout) {

    static final int MIN_TOKEN_LENGTH = 32;
    static final int MIN_ADMIN_PASSWORD_LENGTH = 12;

    public record Admin(String username, String password) {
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
