package kg.beeline.dockermcp;

import static kg.beeline.dockermcp.Json.bool;
import static kg.beeline.dockermcp.Json.list;
import static kg.beeline.dockermcp.Json.map;
import static kg.beeline.dockermcp.Json.str;
import static kg.beeline.dockermcp.Json.stripSlash;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpTool.McpAnnotations;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.stereotype.Component;

/** The MCP tools. All are read-only; servers are managed only in the admin UI. */
@Component
public class DockerTools {

    private static final Logger AUDIT = LoggerFactory.getLogger("audit");

    /** Container names and (prefixes of) IDs. */
    private static final Pattern REF = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$");
    private static final int MAX_SINCE_MINUTES = 7 * 24 * 60;
    private static final String SERVER_PARAM = "Server name, as returned by list_servers.";
    private static final String CONTAINER_PARAM = "Container name or ID, as returned by list_containers.";

    private final ServerRegistry servers;
    private final DockerGateway docker;
    private final DockerMcpProperties props;
    private final Pattern visible;

    public DockerTools(ServerRegistry servers, DockerGateway docker, DockerMcpProperties props) {
        this.servers = servers;
        this.docker = docker;
        this.props = props;
        this.visible = props.compiledNamePattern();
    }

    public record ServerInfo(String name, String host, boolean verified) {
    }

    public record ContainerSummary(String id, String name, String image, String state, String status,
                                   String created, List<String> ports) {
    }

    public record ContainerStatus(String id, String name, String image, String status, boolean running,
                                  boolean restarting, boolean oomKilled, Object exitCode, String error,
                                  String startedAt, String finishedAt, Object restartCount,
                                  String health, List<String> recentHealthChecks) {
    }

    @McpTool(name = "list_servers",
            description = "List the servers whose Docker containers can be read. Pass a server's name to the other "
                    + "tools. Servers that are not verified cannot be used until an admin tests them.",
            annotations = @McpAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true,
                    openWorldHint = false))
    public List<ServerInfo> listServers() {
        AUDIT.info("tool=list_servers");
        return servers.list().stream().map(s -> new ServerInfo(s.name(), s.host(), s.verified())).toList();
    }

    @McpTool(name = "list_containers",
            description = "List Docker containers on one server with id, name, image, state, status and ports. "
                    + "Running containers only unless all=true.",
            annotations = @McpAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true,
                    openWorldHint = false))
    public List<ContainerSummary> listContainers(
            @McpToolParam(description = SERVER_PARAM) String server,
            @McpToolParam(required = false, description = "Also include stopped containers. Default false.")
            Boolean all) {
        AUDIT.info("tool=list_containers server={} all={}", server, all);
        var s = server(server);
        return docker.listContainers(s, Boolean.TRUE.equals(all)).stream()
                .map(c -> {
                    List<String> names = Arrays.stream(String.valueOf(c.get("Names")).split(","))
                            .map(String::strip).filter(n -> !n.isEmpty()).toList();
                    return new ContainerSummary(shortId(str(c, "ID")), names.isEmpty() ? null : names.getFirst(),
                            str(c, "Image"), str(c, "State"), str(c, "Status"), str(c, "CreatedAt"),
                            splitPorts(str(c, "Ports")));
                })
                .filter(c -> isVisible(c.name()))
                .toList();
    }

    @McpTool(name = "container_status",
            description = "Current state of one container: running/exited, exit code, OOM-killed, start and "
                    + "finish times, restart count and health-check status.",
            annotations = @McpAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true,
                    openWorldHint = false))
    public ContainerStatus containerStatus(
            @McpToolParam(description = SERVER_PARAM) String server,
            @McpToolParam(description = CONTAINER_PARAM) String container) {
        AUDIT.info("tool=container_status server={} container={}", server, container);
        var raw = resolve(server(server), container);
        var state = map(raw, "State");
        var health = map(state, "Health");
        List<Object> log = list(health, "Log");
        List<String> recent = log.subList(Math.max(0, log.size() - 3), log.size()).stream()
                .map(o -> o instanceof Map<?, ?> m
                        ? m.get("End") + " exit=" + m.get("ExitCode") + " " + oneLine(String.valueOf(m.get("Output")))
                        : String.valueOf(o))
                .toList();
        return new ContainerStatus(
                shortId(str(raw, "Id")), stripSlash(str(raw, "Name")), str(map(raw, "Config"), "Image"),
                str(state, "Status"), bool(state, "Running"), bool(state, "Restarting"), bool(state, "OOMKilled"),
                state.get("ExitCode"), emptyToNull(str(state, "Error")), str(state, "StartedAt"),
                str(state, "FinishedAt"), raw.get("RestartCount"), str(health, "Status"), recent);
    }

    @McpTool(name = "inspect_container",
            description = "Configuration of one container (like docker inspect, curated): image, command, "
                    + "environment variable NAMES (values are always redacted), labels, ports, mounts, "
                    + "networks, restart policy, resource limits.",
            annotations = @McpAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true,
                    openWorldHint = false))
    public Map<String, Object> inspectContainer(
            @McpToolParam(description = SERVER_PARAM) String server,
            @McpToolParam(description = CONTAINER_PARAM) String container) {
        AUDIT.info("tool=inspect_container server={} container={}", server, container);
        return InspectView.of(resolve(server(server), container));
    }

    @McpTool(name = "container_logs",
            description = "Recent stdout+stderr log lines of one container, oldest first. 'tail' picks the last N "
                    + "lines before 'grep' filters them, so raise tail when grepping for something rare.",
            annotations = @McpAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = false,
                    openWorldHint = false))
    public String containerLogs(
            @McpToolParam(description = SERVER_PARAM) String server,
            @McpToolParam(description = CONTAINER_PARAM) String container,
            @McpToolParam(required = false, description = "Number of last lines to fetch. Default 200, max 2000.")
            Integer tail,
            @McpToolParam(required = false, description = "Only lines from the last N minutes (max 10080 = 7 days).")
            Integer sinceMinutes,
            @McpToolParam(required = false, description = "Keep only lines containing this text (case-insensitive).")
            String grep,
            @McpToolParam(required = false, description = "Prefix each line with its Docker timestamp. Default false.")
            Boolean timestamps) {
        AUDIT.info("tool=container_logs server={} container={} tail={} sinceMinutes={} grep={}", server, container,
                tail, sinceMinutes, grep);
        var s = server(server);
        var raw = resolve(s, container);
        int lines = Math.clamp(tail == null ? props.defaultTailLines() : tail, 1, props.maxTailLines());
        Integer since = sinceMinutes == null || sinceMinutes <= 0 ? null : Math.min(sinceMinutes, MAX_SINCE_MINUTES);

        String text = docker.logs(s, str(raw, "Id"), lines, since, Boolean.TRUE.equals(timestamps));
        if (grep != null && !grep.isBlank()) {
            String needle = grep.toLowerCase(Locale.ROOT);
            text = text.lines()
                    .filter(l -> l.toLowerCase(Locale.ROOT).contains(needle))
                    .collect(Collectors.joining("\n"));
        }
        if (text.isBlank()) {
            return "(no log lines)";
        }
        return keepNewest(text, props.maxLogChars());
    }

    private ServerEntry server(String name) {
        if (name == null || !ServerEntry.NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("Invalid server name '" + name + "': use a name from list_servers");
        }
        return servers.find(name).orElseThrow(() ->
                new IllegalArgumentException("Unknown server '" + name + "': use a name from list_servers"));
    }

    private Map<String, Object> resolve(ServerEntry server, String ref) {
        if (ref == null || !REF.matcher(ref).matches()) {
            throw new IllegalArgumentException("Invalid container reference '" + ref
                    + "': use a container name or ID from list_containers");
        }
        var raw = docker.inspect(server, ref);
        if (!isVisible(stripSlash(str(raw, "Name")))) {
            throw new ContainerNotFoundException(ref);
        }
        return raw;
    }

    private boolean isVisible(String name) {
        return name != null && visible.matcher(name).matches();
    }

    static String keepNewest(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return text;
        }
        int cut = text.length() - maxChars;
        int nl = text.indexOf('\n', cut);
        int from = nl >= 0 && nl < text.length() - 1 ? nl + 1 : cut;
        return "[... " + from + " older characters truncated ...]\n" + text.substring(from);
    }

    private static List<String> splitPorts(String ports) {
        if (ports == null || ports.isBlank()) {
            return List.of();
        }
        return Arrays.stream(ports.split(",\\s*")).map(String::strip).filter(p -> !p.isEmpty()).distinct().toList();
    }

    private static String shortId(String id) {
        return id != null && id.length() > 12 ? id.substring(0, 12) : id;
    }

    private static String oneLine(String s) {
        String t = s.strip().replaceAll("\\s+", " ");
        return t.length() > 200 ? t.substring(0, 200) + "..." : t;
    }

    private static String emptyToNull(String s) {
        return s == null || s.isEmpty() ? null : s;
    }
}
