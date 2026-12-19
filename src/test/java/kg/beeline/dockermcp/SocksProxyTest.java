package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** SSH goes through a SOCKS5 proxy, which resolves the hostname itself (internal names only it can resolve). */
class SocksProxyTest {

    @TempDir
    Path dir;

    SshServer sshd;
    MiniSocks5 socks;

    @BeforeEach
    void start() throws IOException {
        sshd = SshServer.setUpDefaultServer();
        sshd.setHost("127.0.0.1");
        sshd.setPort(0);
        sshd.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(Files.createTempDirectory("sshd").resolve("k.ser")));
        sshd.setPasswordAuthenticator((u, p, s) -> "deploy".equals(u) && "pw".equals(p));
        sshd.setCommandFactory((channel, command) -> new EndToEndTest.FakeDocker(command));
        sshd.start();
        socks = new MiniSocks5();
    }

    @AfterEach
    void stop() throws IOException {
        sshd.stop(true);
        socks.close();
    }

    @Test
    void sshGoesThroughProxyWithRemoteDns() {
        var props = TestProps.props(dir, ".*", "127.0.0.1:" + socks.port());
        var cipher = new SecretCipher(props);
        var runner = new SshRunner(cipher, props);
        var server = new ServerEntry("via-socks", "localhost", sshd.getPort(), "deploy", cipher.encrypt("pw"), false,
                null, "t");

        var r = new SshDockerGateway(runner).testConnection(server);

        assertThat(r.exitCode()).isZero();
        assertThat(r.stdout()).contains("27.3.1");
        assertThat(r.hostKeyFingerprint()).startsWith("SHA256:");
        assertThat(socks.targets).containsExactly("localhost:" + sshd.getPort());
        assertThat(runner.socksProxy()).isEqualTo("127.0.0.1:" + socks.port());
    }

    @Test
    void proxyDownGivesClearError() throws IOException {
        int deadPort;
        try (var s = new ServerSocket(0)) {
            deadPort = s.getLocalPort();
        }
        var props = TestProps.props(dir, ".*", "127.0.0.1:" + deadPort);
        var cipher = new SecretCipher(props);
        var server = new ServerEntry("via-socks", "localhost", sshd.getPort(), "deploy", cipher.encrypt("pw"), false,
                null, "t");

        assertThatThrownBy(() -> new SshDockerGateway(new SshRunner(cipher, props)).testConnection(server))
                .isInstanceOf(RemoteCommandException.class)
                .hasMessageContaining("SOCKS proxy");
    }

    @Test
    void rejectsMalformedProxySetting() {
        for (String bad : new String[] {"1080", "host:", ":1080", "host:99999", "ho st:1080"}) {
            assertThatThrownBy(() -> TestProps.props(dir, ".*", bad)).isInstanceOf(IllegalStateException.class);
        }
        assertThat(TestProps.props(dir, ".*", "  ").socksProxy()).isNull();
    }

    /** Minimal SOCKS5 (no auth, CONNECT only) that records the targets it was asked for. */
    static final class MiniSocks5 implements AutoCloseable {
        final List<String> targets = new CopyOnWriteArrayList<>();
        private final ServerSocket server;

        MiniSocks5() throws IOException {
            server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread t = new Thread(this::acceptLoop, "mini-socks5");
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return server.getLocalPort();
        }

        private void acceptLoop() {
            while (!server.isClosed()) {
                try {
                    Socket client = server.accept();
                    Thread t = new Thread(() -> handle(client));
                    t.setDaemon(true);
                    t.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket client) {
            try (client) {
                var in = new DataInputStream(client.getInputStream());
                OutputStream out = client.getOutputStream();
                in.readUnsignedByte();                          // VER 5
                in.readNBytes(in.readUnsignedByte());           // methods
                out.write(new byte[] {5, 0});                   // no auth
                in.readUnsignedByte();                          // VER
                in.readUnsignedByte();                          // CMD (1 = CONNECT)
                in.readUnsignedByte();                          // RSV
                int atyp = in.readUnsignedByte();
                String host = switch (atyp) {
                    case 1 -> InetAddress.getByAddress(in.readNBytes(4)).getHostAddress();
                    case 3 -> new String(in.readNBytes(in.readUnsignedByte()), StandardCharsets.US_ASCII);
                    case 4 -> InetAddress.getByAddress(in.readNBytes(16)).getHostAddress();
                    default -> throw new IOException("bad atyp " + atyp);
                };
                int port = in.readUnsignedShort();
                targets.add(host + ":" + port);
                try (Socket upstream = new Socket(host, port)) {
                    out.write(new byte[] {5, 0, 0, 1, 0, 0, 0, 0, 0, 0});
                    out.flush();
                    Thread up = pipe(client.getInputStream(), upstream.getOutputStream());
                    pipe(upstream.getInputStream(), out).join();
                    up.join(1000);
                }
            } catch (IOException | InterruptedException ignored) {
                // connection ended
            }
        }

        private static Thread pipe(InputStream from, OutputStream to) {
            Thread t = new Thread(() -> {
                try {
                    from.transferTo(to);
                } catch (IOException ignored) {
                    // closed
                }
            });
            t.setDaemon(true);
            t.start();
            return t;
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
