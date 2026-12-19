package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class SshDockerGatewayTest {

    @Test
    void commandsAreFullyQuoted() {
        assertThat(SshDockerGateway.psCommand(false, false))
                .isEqualTo("'docker' 'ps' '--no-trunc' '--format' '{{json .}}'");
        assertThat(SshDockerGateway.inspectCommand("billing", true))
                .isEqualTo("'sudo' '-n' 'docker' 'inspect' '--type' 'container' '--' 'billing'");
        assertThat(SshDockerGateway.logsCommand("abc123", 50, 30, true, false))
                .isEqualTo("'docker' 'logs' '--tail' '50' '--since' '30m' '--timestamps' '--' 'abc123' 2>&1");
    }

    @Test
    void quotingNeutralisesShellSyntax() {
        assertThat(SshDockerGateway.quote("x'; rm -rf / #")).isEqualTo("'x'\"'\"'; rm -rf / #'");
        assertThat(SshDockerGateway.quote("$(id)")).isEqualTo("'$(id)'");
    }
}
