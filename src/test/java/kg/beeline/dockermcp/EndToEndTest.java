package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The whole path with real network hops: an admin logs in to the UI and adds a server, Test pins its host key over
 * real SSH (an embedded server with a fake `docker`), then an MCP client reads containers through /mcp.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class EndToEndTest {

    static final String SSH_USER = "deploy";
    static final String SSH_PASSWORD = "ssh-pw-SECRET-123";

    static Path dataDir;
    static SshServer sshd;
    static final List<String> remoteCommands = new CopyOnWriteArrayList<>();

    @LocalServerPort
    int port;

    @Autowired
    ServerRegistry registry;

    static final CookieManager cookies = new CookieManager();
    static final HttpClient browser = HttpClient.newBuilder().cookieHandler(cookies)
            .followRedirects(HttpClient.Redirect.NEVER).build();
    static final HttpClient mcpHttp = HttpClient.newHttpClient();
    static String mcpSession;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws IOException {
        dataDir = Files.createTempDirectory("docker-mcp-e2e");
        r.add("docker-mcp.auth-token", () -> TestProps.TOKEN);
        r.add("docker-mcp.encryption-key", () -> TestProps.KEY);
        r.add("docker-mcp.admin.username", () -> TestProps.ADMIN_USER);
        r.add("docker-mcp.admin.password", () -> TestProps.ADMIN_PASSWORD);
        r.add("docker-mcp.data-dir", () -> dataDir.toString());
    }

    @BeforeAll
    static void startSsh() throws IOException {
        sshd = SshServer.setUpDefaultServer();
        sshd.setPort(0);
        sshd.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(
                Files.createTempDirectory("sshd").resolve("hostkey.ser")));
        sshd.setPasswordAuthenticator((user, pw, session) -> SSH_USER.equals(user) && SSH_PASSWORD.equals(pw));
        sshd.setCommandFactory((channel, command) -> new FakeDocker(command));
        sshd.start();
    }

    @AfterAll
    static void stopSsh() throws IOException {
        sshd.stop(true);
    }

    // ---------------------------------------------------------------- tests, in order

    @Test
    @Order(1)
    void mcpRequiresToken() throws Exception {
        assertThat(mcp(INIT, null).statusCode()).isEqualTo(401);
        assertThat(mcp(INIT, "wrong-token-0123456789abcdef0123456789").statusCode()).isEqualTo(401);
    }

    @Test
    @Order(2)
    void mcpTokenDoesNotOpenAdminUi() throws Exception {
        var r = mcpHttp.send(HttpRequest.newBuilder(url("/admin"))
                .header("Authorization", "Bearer " + TestProps.TOKEN).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isIn(302, 401, 403);
        assertThat(r.body()).doesNotContain("Add server");
    }

    @Test
    @Order(3)
    void adminLogsIn() throws Exception {
        var bad = form("/login", Map.of("username", TestProps.ADMIN_USER, "password", "wrong-password-xx",
                "_csrf", csrf(get("/login").body())));
        assertThat(bad.headers().firstValue("Location").orElse("")).contains("error");

        var ok = form("/login", Map.of("username", TestProps.ADMIN_USER, "password", TestProps.ADMIN_PASSWORD,
                "_csrf", csrf(get("/login").body())));
        assertThat(ok.statusCode()).isEqualTo(302);
        assertThat(ok.headers().firstValue("Location").orElse("")).doesNotContain("error");

        var page = get("/admin");
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("No servers yet");
    }

    @Test
    @Order(4)
    void adminAddsServersAndPasswordIsNeverShown() throws Exception {
        assertThat(addServer("fake", SSH_PASSWORD).statusCode()).isEqualTo(302);
        assertThat(addServer("badpw", "not-the-password").statusCode()).isEqualTo(302);

        var page = get("/admin").body();
        assertThat(page).contains("fake", "badpw", "not tested").doesNotContain(SSH_PASSWORD);
        assertThat(Files.readString(dataDir.resolve("servers.json"))).doesNotContain(SSH_PASSWORD);
    }

    @Test
    @Order(5)
    void untestedServerIsRefusedToMcp() throws Exception {
        String body = callTool("list_containers", Map.of("server", "fake"));
        assertThat(body).contains("\"isError\":true").contains("no verified host key");
        assertThat(remoteCommands).isEmpty();
    }

    @Test
    @Order(6)
    void testButtonPinsHostKey() throws Exception {
        var r = form("/admin/servers/fake/test", Map.of("_csrf", csrf(get("/admin").body())));
        assertThat(r.statusCode()).isEqualTo(302);
        var page = get("/admin").body();
        assertThat(page).contains("OK: SSH works, Docker 27.3.1", "Host key pinned: SHA256:");
        assertThat(registry.find("fake").orElseThrow().verified()).isTrue();

        form("/admin/servers/badpw/test", Map.of("_csrf", csrf(page)));
        assertThat(get("/admin").body()).contains("authentication failed for deploy@");
        assertThat(registry.find("badpw").orElseThrow().verified()).isFalse();
    }

    @Test
    @Order(7)
    void mcpReadsContainersOverSsh() throws Exception {
        String servers = callTool("list_servers", Map.of());
        assertThat(servers).contains("fake").doesNotContain(SSH_USER).doesNotContain(SSH_PASSWORD);

        String list = callTool("list_containers", Map.of("server", "fake"));
        assertThat(list).contains("billing-service", "0.0.0.0:18080->8080/tcp").doesNotContain("\"isError\":true");

        String status = callTool("container_status", Map.of("server", "fake", "container", "billing-service"));
        assertThat(status).contains("healthy");

        String inspect = callTool("inspect_container", Map.of("server", "fake", "container", "billing-service"));
        assertThat(inspect).contains("DB_PASSWORD=***").doesNotContain("hunter2");

        String logs = callTool("container_logs", Map.of("server", "fake", "container", "billing-service",
                "grep", "error", "tail", 50));
        assertThat(logs).contains("ERROR db timeout").doesNotContain("INFO started");

        String missing = callTool("container_status", Map.of("server", "fake", "container", "nope"));
        assertThat(missing).contains("\"isError\":true").contains("No such container: nope");

        String injection = callTool("container_logs", Map.of("server", "fake", "container", "x;id"));
        assertThat(injection).contains("\"isError\":true").contains("Invalid container reference");

        assertThat(remoteCommands).isNotEmpty().allSatisfy(c -> assertThat(c).matches(
                "^'docker' '(version|ps|inspect|logs)' .*"));
        assertThat(remoteCommands).anySatisfy(c -> assertThat(c).isEqualTo(
                "'docker' 'logs' '--tail' '50' '--' 'aaaaaaaaaaaa1111111111111111' 2>&1"));
    }

    @Test
    @Order(8)
    void changedHostKeyIsRefused() throws Exception {
        var s = registry.find("fake").orElseThrow();
        registry.save("fake", s.withHostKeyFingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        int before = remoteCommands.size();

        String r = callTool("list_containers", Map.of("server", "fake"));
        assertThat(r).contains("\"isError\":true").contains("HOST KEY CHANGED");
        assertThat(remoteCommands).hasSize(before);
        registry.save("fake", s);
    }

    @Test
    @Order(9)
    void adminRequestsNeedCsrf() throws Exception {
        var r = browser.send(HttpRequest.newBuilder(url("/admin/servers/fake/delete"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("")).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(403);
        assertThat(registry.find("fake")).isPresent();
    }

    @Test
    @Order(10)
    void historyShowsEachCallWithItsToken() throws Exception {
        var page = get("/admin/history").body();
        assertThat(page).contains("list_containers", "billing-service", "default (.env)", "No such container: nope");
        assertThat(page).doesNotContain(TestProps.TOKEN);
        assertThat(Files.readString(dataDir.resolve("history.jsonl"))).contains("container_logs")
                .doesNotContain(TestProps.TOKEN);

        var ids = Pattern.compile("/admin/history/([0-9a-f]{32})").matcher(
                get("/admin/history?tool=container_logs").body()).results().map(m -> m.group(1)).toList();
        assertThat(ids).as("details links").hasSize(2);
        var details = new java.util.ArrayList<String>();
        for (String id : ids) {
            details.add(get("/admin/history/" + id).body());
        }
        assertThat(details).anySatisfy(d -> assertThat(d).contains("Request",
                "&quot;tool&quot; : &quot;container_logs&quot;", "&quot;grep&quot; : &quot;error&quot;",
                "Response", "ERROR db timeout"));
        assertThat(details).anySatisfy(d -> assertThat(d).contains("&quot;container&quot; : &quot;x;id&quot;",
                "Error", "Invalid container reference").doesNotContain("<h2>Response</h2>"));
        assertThat(get("/admin/history/" + "0".repeat(32)).body()).contains("no longer in the history");
        assertThat(get("/admin/history/..%2F..%2Fservers").statusCode()).isNotEqualTo(500);

        var errorsOnly = get("/admin/history?errors=true").body();
        assertThat(errorsOnly).contains("No such container: nope").doesNotContain("grep=error");
    }

    @Test
    @Order(11)
    void createdTokenWorksUntilRevoked() throws Exception {
        var created = form("/admin/tokens", Map.of("name", "ci-bot", "_csrf", csrf(get("/admin/tokens").body())));
        assertThat(created.statusCode()).isEqualTo(302);
        var page = get("/admin/tokens").body();
        var m = Pattern.compile("value=\"(dmcp_[A-Za-z0-9_-]{43})\"").matcher(page);
        assertThat(m.find()).as("new token shown once").isTrue();
        String token = m.group(1);
        assertThat(get("/admin/tokens").body()).doesNotContain(token);
        assertThat(Files.readString(dataDir.resolve("tokens.json"))).contains("ci-bot").doesNotContain(token);

        var init = mcpHttp.send(HttpRequest.newBuilder(url("/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.ofString(INIT)).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(init.statusCode()).isEqualTo(200);
        String session = init.headers().firstValue("Mcp-Session-Id").orElseThrow();
        var call = mcpAs(token, session, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\","
                + "\"params\":{\"name\":\"list_servers\",\"arguments\":{}}}");
        assertThat(call.statusCode()).isEqualTo(200);
        assertThat(get("/admin/history?token=ci-bot").body()).contains("ci-bot", "list_servers")
                .doesNotContain("billing-service");

        var idm = Pattern.compile("/admin/tokens/([0-9a-f-]{36})/revoke").matcher(get("/admin/tokens").body());
        assertThat(idm.find()).isTrue();
        form("/admin/tokens/" + idm.group(1) + "/revoke", Map.of("_csrf", csrf(get("/admin/tokens").body())));
        assertThat(mcpAs(token, session, INIT).statusCode()).isEqualTo(401);
        assertThat(callTool("list_servers", Map.of())).contains("fake");
    }

    // ---------------------------------------------------------------- helpers

    HttpResponse<String> mcpAs(String token, String session, String body) throws Exception {
        return mcpHttp.send(HttpRequest.newBuilder(url("/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("Authorization", "Bearer " + token)
                .header("Mcp-Session-Id", session)
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    static final String INIT = """
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",
             "capabilities":{},"clientInfo":{"name":"test","version":"1"}}}""";

    URI url(String path) {
        return URI.create("http://localhost:" + port + path);
    }

    HttpResponse<String> get(String path) throws Exception {
        return browser.send(HttpRequest.newBuilder(url(path)).build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> form(String path, Map<String, String> fields) throws Exception {
        String body = fields.entrySet().stream()
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        return browser.send(HttpRequest.newBuilder(url(path))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> addServer(String name, String password) throws Exception {
        var f = new LinkedHashMap<String, String>();
        f.put("name", name);
        f.put("host", "127.0.0.1");
        f.put("port", Integer.toString(sshd.getPort()));
        f.put("username", SSH_USER);
        f.put("password", password);
        f.put("_csrf", csrf(get("/admin").body()));
        return form("/admin/servers", f);
    }

    static String csrf(String html) {
        var tag = Pattern.compile("<input[^>]*name=\"_csrf\"[^>]*>").matcher(html);
        assertThat(tag.find()).as("csrf field in page").isTrue();
        var v = Pattern.compile("value=\"([^\"]+)\"").matcher(tag.group());
        assertThat(v.find()).isTrue();
        return v.group(1);
    }

    HttpResponse<String> mcp(String body, String token) throws Exception {
        var b = HttpRequest.newBuilder(url("/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        if (mcpSession != null) {
            b.header("Mcp-Session-Id", mcpSession);
        }
        return mcpHttp.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    String callTool(String name, Map<String, Object> args) throws Exception {
        if (mcpSession == null) {
            var init = mcp(INIT, TestProps.TOKEN);
            assertThat(init.statusCode()).isEqualTo(200);
            mcpSession = init.headers().firstValue("Mcp-Session-Id").orElse(null);
            mcp("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", TestProps.TOKEN);
        }
        String argJson = args.entrySet().stream()
                .map(e -> "\"" + e.getKey() + "\":" + (e.getValue() instanceof Number ? e.getValue() : "\"" + e.getValue() + "\""))
                .collect(Collectors.joining(",", "{", "}"));
        var r = mcp("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"" + name
                + "\",\"arguments\":" + argJson + "}}", TestProps.TOKEN);
        assertThat(r.statusCode()).isEqualTo(200);
        return r.body();
    }

    // ---------------------------------------------------------------- fake remote host

    /** Answers the docker commands this service sends; anything else exits 127. */
    static final class FakeDocker implements Command {
        private final String command;
        private OutputStream out;
        private OutputStream err;
        private ExitCallback exit;

        FakeDocker(String command) {
            this.command = command;
        }

        @Override
        public void start(ChannelSession channel, Environment env) {
            remoteCommands.add(command);
            new Thread(this::respond).start();
        }

        private void respond() {
            int code = 0;
            String stdout = "";
            String stderr = "";
            if (command.startsWith("'docker' 'version'")) {
                stdout = "27.3.1\n";
            } else if (command.startsWith("'docker' 'ps'")) {
                stdout = """
                        {"ID":"aaaaaaaaaaaa1111111111111111","Names":"billing-service","Image":"img:1","State":"running","Status":"Up 1 hour","CreatedAt":"2026-12-19 10:00:00 +0600 +06","Ports":"0.0.0.0:18080->8080/tcp"}
                        """;
            } else if (command.equals("'docker' 'inspect' '--type' 'container' '--' 'billing-service'")) {
                stdout = """
                        [{"Id":"aaaaaaaaaaaa1111111111111111","Name":"/billing-service","RestartCount":0,
                          "State":{"Status":"running","Running":true,"ExitCode":0,"Health":{"Status":"healthy","Log":[]}},
                          "Config":{"Image":"img:1","Env":["DB_PASSWORD=hunter2"]}}]
                        """;
            } else if (command.startsWith("'docker' 'inspect'")) {
                code = 1;
                stdout = "[]\n";
                stderr = "Error: No such container: nope\n";
            } else if (command.startsWith("'docker' 'logs'")) {
                stdout = "INFO started\nERROR db timeout\nINFO request ok\n";
            } else {
                code = 127;
                stderr = "not allowed in fake\n";
            }
            try {
                out.write(stdout.getBytes(StandardCharsets.UTF_8));
                out.flush();
                err.write(stderr.getBytes(StandardCharsets.UTF_8));
                err.flush();
            } catch (IOException ignored) {
                // client went away
            }
            exit.onExit(code);
        }

        @Override
        public void destroy(ChannelSession channel) {
        }

        @Override
        public void setInputStream(InputStream in) {
        }

        @Override
        public void setOutputStream(OutputStream out) {
            this.out = out;
        }

        @Override
        public void setErrorStream(OutputStream err) {
            this.err = err;
        }

        @Override
        public void setExitCallback(ExitCallback callback) {
            this.exit = callback;
        }
    }
}
