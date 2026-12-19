package kg.beeline.dockermcp;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.springframework.stereotype.Component;

import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Runs fixed `docker` commands over SSH. Every argument is validated by the caller and additionally
 * single-quoted here, so nothing a client sends can become shell syntax on the remote host.
 */
@Component
public class SshDockerGateway implements DockerGateway {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {
    };
    private static final TypeReference<List<Map<String, Object>>> LIST = new TypeReference<>() {
    };

    private final SshRunner ssh;

    public SshDockerGateway(SshRunner ssh) {
        this.ssh = ssh;
    }

    @Override
    public List<Map<String, Object>> listContainers(ServerEntry server, boolean all) {
        var r = check(server, ssh.run(server, psCommand(all, server.useSudo()), false));
        var out = new ArrayList<Map<String, Object>>();
        for (String line : r.stdout().split("\n")) {
            if (!line.isBlank()) {
                out.add(parse(line, MAP, server));
            }
        }
        return out;
    }

    @Override
    public Map<String, Object> inspect(ServerEntry server, String ref) {
        var r = ssh.run(server, inspectCommand(ref, server.useSudo()), false);
        if (r.exitCode() != 0 && r.stderr().toLowerCase(Locale.ROOT).contains("no such")) {
            throw new ContainerNotFoundException(ref);
        }
        List<Map<String, Object>> list = parse(check(server, r).stdout(), LIST, server);
        if (list.isEmpty()) {
            throw new ContainerNotFoundException(ref);
        }
        return list.getFirst();
    }

    @Override
    public String logs(ServerEntry server, String containerId, int tail, Integer sinceMinutes, boolean timestamps) {
        return check(server, ssh.run(server, logsCommand(containerId, tail, sinceMinutes, timestamps, server.useSudo()),
                false)).stdout();
    }

    /** Used by the admin UI's Test button; pins the host key on first contact. */
    public SshRunner.Result testConnection(ServerEntry server) {
        return ssh.run(server, command(server.useSudo(), "docker", "version", "--format", "{{.Server.Version}}"), true);
    }

    static String psCommand(boolean all, boolean sudo) {
        return all
                ? command(sudo, "docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}")
                : command(sudo, "docker", "ps", "--no-trunc", "--format", "{{json .}}");
    }

    static String inspectCommand(String ref, boolean sudo) {
        return command(sudo, "docker", "inspect", "--type", "container", "--", ref);
    }

    static String logsCommand(String id, int tail, Integer sinceMinutes, boolean timestamps, boolean sudo) {
        var args = new ArrayList<>(List.of("docker", "logs", "--tail", Integer.toString(tail)));
        if (sinceMinutes != null) {
            args.addAll(List.of("--since", sinceMinutes + "m"));
        }
        if (timestamps) {
            args.add("--timestamps");
        }
        args.addAll(List.of("--", id));
        return command(sudo, args.toArray(String[]::new)) + " 2>&1";
    }

    static String command(boolean sudo, String... argv) {
        var parts = sudo ? Stream.concat(Stream.of("sudo", "-n"), Stream.of(argv)) : Stream.of(argv);
        return parts.map(SshDockerGateway::quote).collect(Collectors.joining(" "));
    }

    static String quote(String arg) {
        return "'" + arg.replace("'", "'\"'\"'") + "'";
    }

    private static SshRunner.Result check(ServerEntry server, SshRunner.Result r) {
        if (r.exitCode() != 0) {
            String err = (r.stderr().isBlank() ? r.stdout() : r.stderr()).strip();
            if (err.length() > 500) {
                err = err.substring(0, 500) + "...";
            }
            String lower = err.toLowerCase(Locale.ROOT);
            if (lower.contains("permission denied") && lower.contains("docker")) {
                err += " (the SSH user needs docker access: add it to the docker group, or enable sudo for this server)";
            }
            throw new RemoteCommandException("docker on '" + server.name() + "' exited " + r.exitCode() + ": " + err);
        }
        return r;
    }

    private static <T> T parse(String text, TypeReference<T> type, ServerEntry server) {
        try {
            return JSON.readValue(text, type);
        } catch (JacksonException e) {
            throw new RemoteCommandException("unexpected docker output from '" + server.name() + "': "
                    + text.substring(0, Math.min(200, text.length())));
        }
    }
}
