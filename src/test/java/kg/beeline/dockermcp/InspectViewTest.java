package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class InspectViewTest {

    static Map<String, Object> sampleInspect() {
        return Map.of(
                "Id", "0123456789abcdef0123456789abcdef",
                "Name", "/billing-service",
                "Image", "sha256:deadbeef",
                "RestartCount", 2,
                "State", Map.of("Status", "running", "Running", true),
                "Config", Map.of(
                        "Image", "registry/billing:1.4.0",
                        "Tty", false,
                        "Env", List.of("DB_PASSWORD=s3cr3t", "SPRING_PROFILES_ACTIVE=prod", "FLAG_ONLY"),
                        "Labels", Map.of("team", "billing")),
                "HostConfig", Map.of("NetworkMode", "bridge", "Privileged", false),
                "Mounts", List.of(Map.of("Type", "bind", "Source", "/srv/billing", "Destination", "/data", "RW", true)),
                "NetworkSettings", Map.of("Networks", Map.of("backend", Map.of("IPAddress", "172.18.0.5"))));
    }

    @Test
    void redactsEveryEnvValueButKeepsNames() {
        var view = InspectView.of(sampleInspect());
        @SuppressWarnings("unchecked")
        var config = (Map<String, Object>) view.get("config");

        assertThat(config.get("env")).isEqualTo(List.of("DB_PASSWORD=***", "SPRING_PROFILES_ACTIVE=***", "FLAG_ONLY=***"));
        assertThat(view.toString()).doesNotContain("s3cr3t").doesNotContain("=prod");
    }

    @Test
    void keepsUsefulFields() {
        var view = InspectView.of(sampleInspect());
        assertThat(view).containsEntry("name", "billing-service")
                .containsEntry("image", "registry/billing:1.4.0")
                .containsEntry("status", "running")
                .containsEntry("restartCount", 2);
        assertThat(view.get("mounts").toString()).contains("/srv/billing", "/data");
        assertThat(view.get("networks").toString()).contains("backend", "172.18.0.5");
    }

    @Test
    void toleratesMissingSections() {
        var view = InspectView.of(Map.of("Id", "abc", "Name", "/x"));
        assertThat(view).containsEntry("name", "x");
    }
}
