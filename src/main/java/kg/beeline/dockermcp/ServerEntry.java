package kg.beeline.dockermcp;

import java.util.regex.Pattern;

/**
 * One SSH host. The password is only ever held encrypted; hostKeyFingerprint is pinned the first time an admin
 * tests the connection, and every later connection must present the same key.
 */
public record ServerEntry(
        String name,
        String host,
        int port,
        String username,
        String encryptedPassword,
        boolean useSudo,
        String hostKeyFingerprint,
        String addedAt) {

    static final Pattern NAME = Pattern.compile("^[a-z0-9][a-z0-9_.-]{0,62}$");
    static final Pattern HOST = Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$|^\\[?[0-9A-Fa-f:.]{2,45}]?$");
    static final Pattern USER = Pattern.compile("^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,31}$");

    public boolean verified() {
        return hostKeyFingerprint != null && !hostKeyFingerprint.isBlank();
    }

    public ServerEntry withHostKeyFingerprint(String fingerprint) {
        return new ServerEntry(name, host, port, username, encryptedPassword, useSudo, fingerprint, addedAt);
    }
}
