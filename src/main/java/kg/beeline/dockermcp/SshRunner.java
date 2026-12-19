package kg.beeline.dockermcp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

import org.springframework.stereotype.Component;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.HostKeyRepository;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.ProxySOCKS5;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;

/** Runs one command over SSH with password auth and a pinned host key. A new session per call. */
@Component
public class SshRunner {

    static final int MAX_OUTPUT_BYTES = 8 * 1024 * 1024;

    public record Result(int exitCode, String stdout, String stderr, String hostKeyFingerprint) {
    }

    private final SecretCipher cipher;
    private final Duration connectTimeout;
    private final Duration commandTimeout;
    private final DockerMcpProperties.HostPort socksProxy;

    public SshRunner(SecretCipher cipher, DockerMcpProperties props) {
        this.cipher = cipher;
        this.connectTimeout = props.sshConnectTimeout();
        this.commandTimeout = props.sshCommandTimeout();
        this.socksProxy = props.socksProxy();
    }

    /** "host:port" of the SOCKS proxy in use, or null when connecting directly. */
    public String socksProxy() {
        return socksProxy == null ? null : socksProxy.toString();
    }

    /**
     * @param trustNewHostKey only true when an admin presses "Test" on a server with no pinned key yet; the
     *                        key seen is then returned in the result so the caller can pin it.
     */
    public Result run(ServerEntry server, String command, boolean trustNewHostKey) {
        if (!server.verified() && !trustNewHostKey) {
            throw new RemoteCommandException("server '" + server.name() + "' has no verified host key yet: an admin "
                    + "must press Test for it in the admin UI");
        }
        var hostKeys = new PinnedHostKeyRepository(server.hostKeyFingerprint());
        Session session = null;
        ChannelExec channel = null;
        try {
            var jsch = new JSch();
            jsch.setHostKeyRepository(hostKeys);
            session = jsch.getSession(server.username(), server.host(), server.port());
            if (socksProxy != null) {
                session.setProxy(new ProxySOCKS5(socksProxy.host(), socksProxy.port()));
            }
            String password = cipher.decrypt(server.encryptedPassword());
            session.setPassword(password);
            session.setUserInfo(new PasswordUserInfo(password));
            session.setConfig("StrictHostKeyChecking", "yes");
            session.setConfig("PreferredAuthentications", "password,keyboard-interactive");
            session.setTimeout((int) commandTimeout.toMillis());
            session.connect((int) connectTimeout.toMillis());

            channel = (ChannelExec) session.openChannel("exec");
            channel.setCommand(command);
            channel.setInputStream(null);
            InputStream out = channel.getInputStream();
            InputStream err = channel.getErrStream();
            channel.connect((int) connectTimeout.toMillis());

            var stdout = new ByteArrayOutputStream();
            var stderr = new ByteArrayOutputStream();
            long deadline = System.nanoTime() + commandTimeout.toNanos();
            byte[] buf = new byte[16 * 1024];
            while (true) {
                boolean read = drain(out, stdout, buf) | drain(err, stderr, buf);
                if (channel.isClosed() && out.available() == 0 && err.available() == 0) {
                    break;
                }
                if (stdout.size() + stderr.size() > MAX_OUTPUT_BYTES) {
                    throw new RemoteCommandException("output from '" + server.name() + "' exceeded "
                            + MAX_OUTPUT_BYTES / (1024 * 1024) + " MiB; ask for fewer lines");
                }
                if (System.nanoTime() > deadline) {
                    throw new RemoteCommandException("command on '" + server.name() + "' timed out after "
                            + commandTimeout.toSeconds() + "s");
                }
                if (!read) {
                    Thread.sleep(20);
                }
            }
            return new Result(channel.getExitStatus(), stdout.toString(StandardCharsets.UTF_8),
                    stderr.toString(StandardCharsets.UTF_8), hostKeys.seenFingerprint());
        } catch (JSchException e) {
            throw new RemoteCommandException(describe(server, e, hostKeys), e);
        } catch (IOException e) {
            throw new RemoteCommandException("I/O error talking to '" + server.name() + "': " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RemoteCommandException("interrupted", e);
        } finally {
            if (channel != null) {
                channel.disconnect();
            }
            if (session != null) {
                session.disconnect();
            }
        }
    }

    private static boolean drain(InputStream in, ByteArrayOutputStream to, byte[] buf) throws IOException {
        boolean any = false;
        while (in.available() > 0) {
            int n = in.read(buf, 0, buf.length);
            if (n < 0) {
                break;
            }
            to.write(buf, 0, n);
            any = true;
        }
        return any;
    }

    private static String describe(ServerEntry s, JSchException e, PinnedHostKeyRepository keys) {
        String where = "'" + s.name() + "' (" + s.host() + ":" + s.port() + ")";
        String msg = String.valueOf(e.getMessage());
        if (msg.contains("Auth fail") || msg.contains("Auth cancel")) {
            return "authentication failed for " + s.username() + "@" + s.host() + ":" + s.port() + " (server '"
                    + s.name() + "'): wrong username or password, or password login is disabled on the server";
        }
        if (keys.mismatch()) {
            return "HOST KEY CHANGED for " + where + ": expected " + s.hostKeyFingerprint() + " but the server presented "
                    + keys.seenFingerprint() + ". This can mean a man-in-the-middle attack, or that the server was "
                    + "reinstalled. Verify it, then reset the host key in the admin UI.";
        }
        if (keys.seenFingerprint() == null && msg.toLowerCase().contains("proxy")) {
            return "cannot reach " + where + " through the SOCKS proxy: " + msg
                    + " (is the tunnel up, and can it reach that host?)";
        }
        return "SSH error for " + where + ": " + msg;
    }

    static String fingerprint(byte[] key) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(key);
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Accepts exactly the pinned fingerprint; with nothing pinned, accepts and remembers what it saw. */
    static final class PinnedHostKeyRepository implements HostKeyRepository {

        private final String expected;
        private final AtomicReference<String> seen = new AtomicReference<>();
        private volatile boolean mismatch;

        PinnedHostKeyRepository(String expected) {
            this.expected = expected == null || expected.isBlank() ? null : expected;
        }

        String seenFingerprint() {
            return seen.get();
        }

        boolean mismatch() {
            return mismatch;
        }

        @Override
        public int check(String host, byte[] key) {
            String fp = fingerprint(key);
            seen.set(fp);
            if (expected == null) {
                return OK;
            }
            if (MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), fp.getBytes(StandardCharsets.UTF_8))) {
                return OK;
            }
            mismatch = true;
            return CHANGED;
        }

        @Override
        public void add(HostKey hostkey, UserInfo ui) {
        }

        @Override
        public void remove(String host, String type) {
        }

        @Override
        public void remove(String host, String type, byte[] key) {
        }

        @Override
        public String getKnownHostsRepositoryID() {
            return "pinned";
        }

        @Override
        public HostKey[] getHostKey() {
            return new HostKey[0];
        }

        @Override
        public HostKey[] getHostKey(String host, String type) {
            return new HostKey[0];
        }
    }

    /** Answers password and keyboard-interactive prompts; refuses everything else. */
    private record PasswordUserInfo(String password) implements UserInfo, UIKeyboardInteractive {

        @Override
        public String getPassphrase() {
            return null;
        }

        @Override
        public String getPassword() {
            return password;
        }

        @Override
        public boolean promptPassword(String message) {
            return true;
        }

        @Override
        public boolean promptPassphrase(String message) {
            return false;
        }

        @Override
        public boolean promptYesNo(String message) {
            return false;
        }

        @Override
        public void showMessage(String message) {
        }

        @Override
        public String[] promptKeyboardInteractive(String destination, String name, String instruction,
                                                  String[] prompt, boolean[] echo) {
            String[] answers = new String[prompt.length];
            for (int i = 0; i < prompt.length; i++) {
                if (!prompt[i].toLowerCase().contains("password")) {
                    return null;
                }
                answers[i] = password;
            }
            return answers;
        }
    }
}
