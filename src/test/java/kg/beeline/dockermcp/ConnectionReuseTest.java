package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.session.SessionListener;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** One SSH connection per server, reused, never two at once, closed when idle, replaced when dead or edited. */
class ConnectionReuseTest {

    static final String VERSION = "'docker' 'version' '--format' '{{.Server.Version}}'";

    @TempDir
    Path dir;

    SshServer sshd;
    final AtomicInteger logins = new AtomicInteger();
    final AtomicInteger open = new AtomicInteger();
    final AtomicInteger maxOpen = new AtomicInteger();
    SshRunner runner;
    SecretCipher cipher;

    @BeforeEach
    void start() throws IOException {
        sshd = SshServer.setUpDefaultServer();
        sshd.setHost("127.0.0.1");
        sshd.setPort(0);
        sshd.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(Files.createTempDirectory("sshd").resolve("k.ser")));
        sshd.setPasswordAuthenticator((u, p, s) -> "deploy".equals(u) && "pw".equals(p));
        sshd.setCommandFactory((channel, command) -> new EndToEndTest.FakeDocker(command));
        sshd.addSessionListener(new SessionListener() {
            @Override
            public void sessionCreated(Session session) {
                logins.incrementAndGet();
                maxOpen.accumulateAndGet(open.incrementAndGet(), Math::max);
            }

            @Override
            public void sessionClosed(Session session) {
                open.decrementAndGet();
            }
        });
        sshd.start();
    }

    @AfterEach
    void stop() throws IOException {
        if (runner != null) {
            runner.shutdown();
        }
        sshd.stop(true);
    }

    /** A runner, and a server pinned through Test (which uses, and closes, a connection of its own). */
    ServerEntry setUp(Duration idle) throws Exception {
        var props = TestProps.props(dir, ".*", null, idle);
        cipher = new SecretCipher(props);
        runner = new SshRunner(cipher, props);
        var unpinned = new ServerEntry("s1", "127.0.0.1", sshd.getPort(), "deploy", cipher.encrypt("pw"), false,
                null, "t");
        var test = runner.run(unpinned, VERSION, true);
        assertThat(test.exitCode()).isZero();
        assertThat(runner.openConnections()).isZero();
        awaitOpen(0);
        logins.set(0);
        maxOpen.set(0);
        return unpinned.withHostKeyFingerprint(test.hostKeyFingerprint());
    }

    @Test
    void reusesOneConnection() throws Exception {
        var server = setUp(Duration.ofMinutes(3));
        for (int i = 0; i < 5; i++) {
            assertThat(runner.run(server, VERSION, false).stdout()).isEqualTo("27.3.1\n");
        }
        assertThat(logins.get()).isEqualTo(1);
        assertThat(runner.openConnections()).isEqualTo(1);
    }

    @Test
    void parallelCallsNeverOpenASecondConnection() throws Exception {
        var server = setUp(Duration.ofMinutes(3));
        ExecutorService pool = Executors.newFixedThreadPool(12);
        try {
            var go = new CountDownLatch(1);
            List<Future<SshRunner.Result>> results = new ArrayList<>();
            for (int i = 0; i < 24; i++) {
                results.add(pool.submit(() -> {
                    go.await();
                    return runner.run(server, VERSION, false);
                }));
            }
            go.countDown();
            for (var r : results) {
                assertThat(r.get().stdout()).isEqualTo("27.3.1\n");
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(logins.get()).isEqualTo(1);
        assertThat(maxOpen.get()).isEqualTo(1);
    }

    @Test
    void closesWhenIdleAndReconnectsOnNextCall() throws Exception {
        var server = setUp(Duration.ofMillis(300));
        runner.run(server, VERSION, false);
        assertThat(runner.openConnections()).isEqualTo(1);

        awaitOpen(0);
        assertThat(runner.openConnections()).isZero();

        assertThat(runner.run(server, VERSION, false).exitCode()).isZero();
        assertThat(logins.get()).isEqualTo(2);
    }

    @Test
    void replacesADeadConnection() throws Exception {
        var server = setUp(Duration.ofMinutes(3));
        runner.run(server, VERSION, false);
        for (var s : sshd.getActiveSessions()) {
            s.close(true);
        }
        awaitOpen(0);

        assertThat(runner.run(server, VERSION, false).stdout()).isEqualTo("27.3.1\n");
        assertThat(logins.get()).isEqualTo(2);
        assertThat(runner.openConnections()).isEqualTo(1);
    }

    @Test
    void editedServerGetsANewConnectionAndTheOldOneCloses() throws Exception {
        var server = setUp(Duration.ofMinutes(3));
        runner.run(server, VERSION, false);
        var edited = new ServerEntry(server.name(), server.host(), server.port(), server.username(),
                cipher.encrypt("pw"), false, server.hostKeyFingerprint(), server.addedAt());

        runner.run(edited, VERSION, false);
        assertThat(logins.get()).isEqualTo(2);
        awaitOpen(1);
        assertThat(maxOpen.get()).isLessThanOrEqualTo(2);

        runner.closeConnection(server.name());
        awaitOpen(0);
        assertThat(runner.openConnections()).isZero();
    }

    private void awaitOpen(int n) throws InterruptedException {
        long until = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (open.get() != n && System.nanoTime() < until) {
            Thread.sleep(20);
        }
        assertThat(open.get()).as("open SSH connections on the server").isEqualTo(n);
    }
}
