package kg.beeline.dockermcp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import jakarta.annotation.PreDestroy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

/**
 * Runs commands over SSH with password auth and a pinned host key.
 *
 * <p>Keeps at most one SSH connection per server and reuses it: each command runs in its own channel inside that
 * connection, so only the first call pays for the TCP/SSH handshake and login. A connection is closed after
 * {@code docker-mcp.ssh-idle-timeout} (default 3m) without use, when the server is edited or deleted in the admin UI,
 * and on shutdown. If a reused connection turns out to be dead, it is replaced once, before the command is sent.
 * The admin UI's Test always uses a fresh connection of its own, so it checks the real login and host key.
 */
@Component
public class SshRunner {

    private static final Logger LOG = LoggerFactory.getLogger(SshRunner.class);
    static final int MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
    /** Concurrent commands on one connection; OpenSSH allows 10 sessions per connection by default (MaxSessions). */
    static final int MAX_CHANNELS = 8;

    public record Result(int exitCode, String stdout, String stderr, String hostKeyFingerprint) {
    }

    /** The one open connection to a server, and what it was opened with. */
    private static final class Conn {
        final ServerEntry opened;
        final Session session;
        final PinnedHostKeyRepository hostKeys;
        final Semaphore channels = new Semaphore(MAX_CHANNELS, true);
        int inUse;
        long lastUsed = System.nanoTime();

        Conn(ServerEntry opened, Session session, PinnedHostKeyRepository hostKeys) {
            this.opened = opened;
            this.session = session;
            this.hostKeys = hostKeys;
        }
    }

    private final SecretCipher cipher;
    private final Duration connectTimeout;
    private final Duration commandTimeout;
    private final Duration idleTimeout;
    private final DockerMcpProperties.HostPort socksProxy;
    /** Guarded by {@code this}: at most one connection per server name. */
    private final Map<String, Conn> conns = new HashMap<>();
    /** Per server: only one thread opens its connection at a time, so there is never a second one. */
    private final Map<String, Object> openLocks = new ConcurrentHashMap<>();
    private final ScheduledExecutorService reaper;

    public SshRunner(SecretCipher cipher, DockerMcpProperties props) {
        this.cipher = cipher;
        this.connectTimeout = props.sshConnectTimeout();
        this.commandTimeout = props.sshCommandTimeout();
        this.idleTimeout = props.sshIdleTimeout();
        this.socksProxy = props.socksProxy();
        this.reaper = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ssh-idle-reaper");
            t.setDaemon(true);
            return t;
        });
        long every = Math.clamp(idleTimeout.toMillis() / 6, 20, 30_000);
        reaper.scheduleWithFixedDelay(this::closeIdle, every, every, TimeUnit.MILLISECONDS);
    }

    /** "host:port" of the SOCKS proxy in use, or null when connecting directly. */
    public String socksProxy() {
        return socksProxy == null ? null : socksProxy.toString();
    }

    /**
     * @param trustNewHostKey only true when an admin presses "Test" on a server: runs on a fresh connection of its
     *                        own (never the shared one), and with no pinned key yet returns the key seen so the
     *                        caller can pin it.
     */
    public Result run(ServerEntry server, String command, boolean trustNewHostKey) {
        if (trustNewHostKey) {
            return runOnce(server, command);
        }
        if (!server.verified()) {
            throw new RemoteCommandException("server '" + server.name() + "' has no verified host key yet: an admin "
                    + "must press Test for it in the admin UI");
        }
        boolean[] fresh = new boolean[1];
        Conn c = lease(server, fresh);
        try {
            try {
                return exec(server, c, command);
            } catch (ChannelOpenFailed e) {
                if (fresh[0]) {
                    throw new RemoteCommandException(describe(server, e.cause, c.hostKeys), e.cause);
                }
                // The reused connection died while idle: the command was not sent. Replace it once and retry.
                LOG.info("ssh connection to '{}' was dead ({}), reconnecting", server.name(), e.cause.getMessage());
                Conn dead = c;
                c = null;
                release(dead);
                close(server.name(), open -> open == dead);
                c = lease(server, fresh);
                try {
                    return exec(server, c, command);
                } catch (ChannelOpenFailed again) {
                    throw new RemoteCommandException(describe(server, again.cause, c.hostKeys), again.cause);
                }
            }
        } finally {
            if (c != null) {
                release(c);
            }
        }
    }

    /** Closes the server's connection, if open (after its running commands finish). Call when it changes. */
    public void closeConnection(String serverName) {
        close(serverName, c -> true);
    }

    /** Number of open connections, for tests. */
    synchronized int openConnections() {
        return conns.size();
    }

    @PreDestroy
    void shutdown() {
        reaper.shutdownNow();
        List<Conn> all;
        synchronized (this) {
            all = new ArrayList<>(conns.values());
            conns.clear();
        }
        all.forEach(c -> c.session.disconnect());
    }

    // ---------------------------------------------------------------- connections

    /** The server's connection, opened if needed, marked in use. Never two connections to one server. */
    private Conn lease(ServerEntry server, boolean[] fresh) {
        fresh[0] = false;
        synchronized (this) {
            Conn c = usable(server);
            if (c != null) {
                c.inUse++;
                return c;
            }
        }
        synchronized (openLocks.computeIfAbsent(server.name(), k -> new Object())) {
            synchronized (this) {
                // Someone may have opened it while we waited for the lock.
                Conn c = usable(server);
                if (c != null) {
                    c.inUse++;
                    return c;
                }
            }
            // Retire a stale or outdated connection before opening its replacement.
            Conn old;
            synchronized (this) {
                old = conns.remove(server.name());
            }
            if (old != null) {
                retire(old);
            }
            var hostKeys = new PinnedHostKeyRepository(server.hostKeyFingerprint());
            Session session;
            try {
                session = connect(server, hostKeys);
            } catch (JSchException e) {
                throw new RemoteCommandException(describe(server, e, hostKeys), e);
            }
            LOG.info("ssh connected to '{}' ({}@{}:{})", server.name(), server.username(), server.host(), server.port());
            Conn c = new Conn(server, session, hostKeys);
            synchronized (this) {
                conns.put(server.name(), c);
                c.inUse++;
            }
            fresh[0] = true;
            return c;
        }
    }

    /** The open connection if it is alive and was opened with exactly these settings. Caller holds {@code this}. */
    private Conn usable(ServerEntry server) {
        Conn c = conns.get(server.name());
        return c != null && c.session.isConnected() && c.opened.equals(server) ? c : null;
    }

    private void release(Conn c) {
        boolean closeNow;
        synchronized (this) {
            c.inUse--;
            c.lastUsed = System.nanoTime();
            // Retired while we were using it (server edited, or replaced): close once the last user is done.
            closeNow = c.inUse == 0 && conns.get(c.opened.name()) != c;
        }
        if (closeNow) {
            c.session.disconnect();
        }
    }

    private void close(String name, java.util.function.Predicate<Conn> when) {
        Conn c;
        synchronized (this) {
            c = conns.get(name);
            if (c == null || !when.test(c)) {
                return;
            }
            conns.remove(name);
        }
        retire(c);
    }

    /** Already removed from {@code conns}: disconnect now if idle, else the last {@link #release} does. */
    private void retire(Conn c) {
        boolean idle;
        synchronized (this) {
            idle = c.inUse == 0;
        }
        if (idle) {
            c.session.disconnect();
            LOG.info("ssh connection to '{}' closed", c.opened.name());
        }
    }

    private void closeIdle() {
        try {
            List<String> idle;
            long now = System.nanoTime();
            synchronized (this) {
                idle = conns.entrySet().stream()
                        .filter(e -> e.getValue().inUse == 0 && now - e.getValue().lastUsed >= idleTimeout.toNanos())
                        .map(Map.Entry::getKey).toList();
            }
            for (String name : idle) {
                close(name, c -> c.inUse == 0 && System.nanoTime() - c.lastUsed >= idleTimeout.toNanos());
            }
        } catch (RuntimeException e) {
            LOG.warn("closing idle ssh connections failed", e);
        }
    }

    private Session connect(ServerEntry server, PinnedHostKeyRepository hostKeys) throws JSchException {
        var jsch = new JSch();
        jsch.setHostKeyRepository(hostKeys);
        Session session = jsch.getSession(server.username(), server.host(), server.port());
        if (socksProxy != null) {
            session.setProxy(new ProxySOCKS5(socksProxy.host(), socksProxy.port()));
        }
        String password = cipher.decrypt(server.encryptedPassword());
        session.setPassword(password);
        session.setUserInfo(new PasswordUserInfo(password));
        session.setConfig("StrictHostKeyChecking", "yes");
        session.setConfig("PreferredAuthentications", "password,keyboard-interactive");
        session.connect((int) connectTimeout.toMillis());
        // Keep an idle connection alive and notice a dead one: ping every 30s, give up after 3 missed replies.
        session.setServerAliveInterval(30_000);
        session.setServerAliveCountMax(3);
        return session;
    }

    // ---------------------------------------------------------------- commands

    /** The admin's Test: a connection of its own, closed right after. */
    private Result runOnce(ServerEntry server, String command) {
        var hostKeys = new PinnedHostKeyRepository(server.hostKeyFingerprint());
        Session session = null;
        closeConnection(server.name());
        try {
            session = connect(server, hostKeys);
            Conn c = new Conn(server, session, hostKeys);
            try {
                return exec(server, c, command);
            } catch (ChannelOpenFailed e) {
                throw new RemoteCommandException(describe(server, e.cause, hostKeys), e.cause);
            }
        } catch (JSchException e) {
            throw new RemoteCommandException(describe(server, e, hostKeys), e);
        } finally {
            if (session != null) {
                session.disconnect();
            }
        }
    }

    /** Opening the channel failed, so the command was never sent and may safely be retried. */
    private static final class ChannelOpenFailed extends Exception {
        final JSchException cause;

        ChannelOpenFailed(JSchException cause) {
            super(cause);
            this.cause = cause;
        }
    }

    private Result exec(ServerEntry server, Conn c, String command) throws ChannelOpenFailed {
        try {
            if (!c.channels.tryAcquire(commandTimeout.toMillis(), TimeUnit.MILLISECONDS)) {
                throw new RemoteCommandException("too many commands running on '" + server.name() + "' at once; "
                        + "try again");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RemoteCommandException("interrupted", e);
        }
        ChannelExec channel = null;
        try {
            InputStream out;
            InputStream err;
            try {
                channel = (ChannelExec) c.session.openChannel("exec");
                channel.setCommand(command);
                channel.setInputStream(null);
                out = channel.getInputStream();
                err = channel.getErrStream();
                channel.connect((int) connectTimeout.toMillis());
            } catch (JSchException e) {
                throw new ChannelOpenFailed(e);
            }

            var stdout = new ByteArrayOutputStream();
            var stderr = new ByteArrayOutputStream();
            long deadline = System.nanoTime() + commandTimeout.toNanos();
            byte[] buf = new byte[16 * 1024];
            while (true) {
                boolean read = drain(out, stdout, buf) | drain(err, stderr, buf);
                if (channel.isClosed() && out.available() == 0 && err.available() == 0) {
                    break;
                }
                if (!c.session.isConnected()) {
                    throw new RemoteCommandException("SSH connection to '" + server.name() + "' dropped while "
                            + "running the command");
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
                    stderr.toString(StandardCharsets.UTF_8), c.hostKeys.seenFingerprint());
        } catch (IOException e) {
            throw new RemoteCommandException("I/O error talking to '" + server.name() + "': " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RemoteCommandException("interrupted", e);
        } finally {
            if (channel != null) {
                channel.disconnect();
            }
            c.channels.release();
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
