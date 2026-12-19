package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DockerToolsTest {

    static final String BILLING_ID = "aaaaaaaaaaaa1111111111111111";

    @TempDir
    Path dir;

    /** In-memory Docker host; records the calls it gets. */
    static class FakeDocker implements DockerGateway {
        final List<String> calls = new ArrayList<>();
        String logs = "";

        @Override
        public List<Map<String, Object>> listContainers(ServerEntry server, boolean all) {
            calls.add("ps all=" + all);
            return List.of(
                    Map.of("ID", BILLING_ID, "Names", "billing-service", "Image", "img:1", "State", "running",
                            "Status", "Up 2 hours", "CreatedAt", "2026-12-19 10:00:00 +0600 +06",
                            "Ports", "0.0.0.0:18080->8080/tcp, [::]:18080->8080/tcp"),
                    Map.of("ID", "bbbbbbbbbbbbbbbb", "Names", "postgres", "Image", "postgres:16", "State", "running",
                            "Status", "Up", "CreatedAt", "x", "Ports", ""));
        }

        @Override
        public Map<String, Object> inspect(ServerEntry server, String ref) {
            calls.add("inspect " + ref);
            if (!ref.equals("billing-service") && !ref.equals("postgres")) {
                throw new ContainerNotFoundException(ref);
            }
            return Map.of(
                    "Id", ref.equals("postgres") ? "cccccccccccc" : BILLING_ID,
                    "Name", "/" + ref,
                    "RestartCount", 0,
                    "State", Map.of("Status", "running", "Running", true, "ExitCode", 0,
                            "Health", Map.of("Status", "healthy",
                                    "Log", List.of(Map.of("End", "t1", "ExitCode", 0, "Output", "ok\n")))),
                    "Config", Map.of("Image", "img:1", "Env", List.of("PASSWORD=hunter2")));
        }

        @Override
        public String logs(ServerEntry server, String id, int tail, Integer sinceMinutes, boolean timestamps) {
            calls.add("logs " + id + " tail=" + tail + " since=" + sinceMinutes + " ts=" + timestamps);
            return logs;
        }
    }

    FakeDocker docker = new FakeDocker();

    DockerTools tools(String pattern) {
        var props = TestProps.props(dir, pattern);
        var reg = new ServerRegistry(props);
        reg.save(null, new ServerEntry("prod-1", "10.0.0.5", 22, "deploy", "v1:x", false, "SHA256:k", "t"));
        return new DockerTools(reg, docker, props, new CallHistory(props));
    }

    @Test
    void listsServersWithoutCredentials() {
        var list = tools(".*").listServers();
        assertThat(list).containsExactly(new DockerTools.ServerInfo("prod-1", "10.0.0.5", true));
    }

    @Test
    void listsContainersAndHidesNonMatchingNames() {
        var list = tools("billing-.*").listContainers("prod-1", null);

        assertThat(list).hasSize(1);
        var c = list.getFirst();
        assertThat(c.id()).isEqualTo("aaaaaaaaaaaa");
        assertThat(c.name()).isEqualTo("billing-service");
        assertThat(c.ports()).containsExactly("0.0.0.0:18080->8080/tcp", "[::]:18080->8080/tcp");
        assertThat(docker.calls).containsExactly("ps all=false");
    }

    @Test
    void statusReportsHealth() {
        var s = tools(".*").containerStatus("prod-1", "billing-service");
        assertThat(s.running()).isTrue();
        assertThat(s.health()).isEqualTo("healthy");
        assertThat(s.recentHealthChecks()).containsExactly("t1 exit=0 ok");
    }

    @Test
    void inspectRedactsEnv() {
        assertThat(tools(".*").inspectContainer("prod-1", "billing-service").toString())
                .contains("PASSWORD=***").doesNotContain("hunter2");
    }

    @Test
    void logsAreClampedAndGrepped() {
        docker.logs = "INFO started\nERROR db timeout\nINFO request ok\n";
        String out = tools(".*").containerLogs("prod-1", "billing-service", 999_999, 99_999, "error", null);

        assertThat(out).isEqualTo("ERROR db timeout");
        assertThat(docker.calls).contains("logs " + BILLING_ID + " tail=2000 since=10080 ts=false");
    }

    @Test
    void hiddenContainerLooksLikeMissing() {
        assertThatThrownBy(() -> tools("billing-.*").containerLogs("prod-1", "postgres", 10, null, null, null))
                .isInstanceOf(ContainerNotFoundException.class)
                .hasMessage("No such container: postgres");
    }

    @Test
    void unknownServer() {
        assertThatThrownBy(() -> tools(".*").listContainers("prod-9", null))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("list_servers");
    }

    @Test
    void rejectsBadReferencesWithoutCallingDocker() {
        var t = tools(".*");
        for (String bad : new String[] {"../x", "a/b", "", " x", "x;id", "-rm", "$(id)"}) {
            assertThatThrownBy(() -> t.inspectContainer("prod-1", bad)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> t.listContainers(bad, null)).isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(docker.calls).isEmpty();
    }

    @Test
    void keepNewestTruncatesAtLineBoundary() {
        String text = "line1\nline2\nline3\n";
        assertThat(DockerTools.keepNewest(text, 8)).isEqualTo("[... 12 older characters truncated ...]\nline3\n");
        assertThat(DockerTools.keepNewest(text, 100)).isEqualTo(text);
    }
}
