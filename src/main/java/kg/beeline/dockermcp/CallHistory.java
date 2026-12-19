package kg.beeline.dockermcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Every MCP tool call: when, with which token, what, and whether it worked. The newest {@value #KEEP} summaries stay
 * in memory for the admin UI and are appended to {dataDir}/history.jsonl, so they survive a restart. The full request
 * and response of the newest {@value #KEEP_DETAILS} calls are kept as one file each in {dataDir}/history/.
 */
@Component
public class CallHistory {

    static final int KEEP = 2000;
    static final int KEEP_DETAILS = 500;
    private static final Logger AUDIT = LoggerFactory.getLogger("audit");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final JsonMapper PRETTY = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();
    private static final int MAX_ERROR = 500;
    private static final int MAX_RESPONSE_CHARS = 250_000;
    private static final Pattern ID = Pattern.compile("^[0-9a-f]{32}$");

    public record Call(String id, String time, String token, String tool, String server, String container,
                       String args, boolean ok, String error, long ms) {
    }

    /** What the client sent and what it got back. {@code response} is pretty JSON, or the text for logs. */
    public record Detail(String id, String request, String response, String error) {
    }

    private final Path file;
    private final Path detailDir;
    private final Deque<Call> calls = new ArrayDeque<>();
    private final Deque<String> detailIds = new ArrayDeque<>();

    public CallHistory(DockerMcpProperties props) {
        this.file = props.dataDir().resolve("history.jsonl");
        this.detailDir = props.dataDir().resolve("history");
        load();
        loadDetails();
    }

    /**
     * Runs one tool call and records it, whether it returns or throws. {@code arguments} are the tool's arguments as
     * the client sent them (nulls for the ones it left out); "server" and "container" get their own columns.
     */
    public <T> T record(String tool, Map<String, Object> arguments, Supplier<T> body) {
        long start = System.nanoTime();
        String token = currentToken();
        String id = UUID.randomUUID().toString().replace("-", "");
        String server = str(arguments.get("server"));
        String container = str(arguments.get("container"));
        String argText = arguments.entrySet().stream()
                .filter(e -> e.getValue() != null && !e.getKey().equals("server") && !e.getKey().equals("container"))
                .map(e -> e.getKey() + "=" + e.getValue())
                .collect(Collectors.joining(" "));
        var request = new LinkedHashMap<String, Object>();
        request.put("tool", tool);
        request.put("arguments", arguments);
        try {
            T result = body.get();
            add(new Call(id, Instant.now().toString(), token, tool, server, container, argText, true, null,
                    ms(start)), request, render(result), null);
            return result;
        } catch (RuntimeException e) {
            String msg = String.valueOf(e.getMessage()).strip();
            add(new Call(id, Instant.now().toString(), token, tool, server, container, argText, false,
                    msg.length() > MAX_ERROR ? msg.substring(0, MAX_ERROR) + "..." : msg, ms(start)),
                    request, null, msg);
            throw e;
        }
    }

    /** Newest first. */
    public synchronized List<Call> recent() {
        List<Call> out = new ArrayList<>(calls);
        return out.reversed();
    }

    public synchronized Optional<Call> find(String id) {
        return id == null ? Optional.empty() : calls.stream().filter(c -> id.equals(c.id())).findFirst();
    }

    /** The full request and response, if still kept. */
    public Optional<Detail> detail(String id) {
        if (id == null || !ID.matcher(id).matches()) {
            return Optional.empty();
        }
        Path f = detailDir.resolve(id + ".json");
        if (!Files.exists(f)) {
            return Optional.empty();
        }
        try {
            return Optional.of(JSON.readValue(Files.readString(f), Detail.class));
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
    }

    public synchronized boolean hasDetail(String id) {
        return id != null && detailIds.contains(id);
    }

    private synchronized void add(Call c, Map<String, Object> request, String response, String error) {
        AUDIT.info("tool={} token=\"{}\" server={} container={} args=\"{}\" ok={} ms={}{}", c.tool(), c.token(),
                c.server(), c.container(), c.args(), c.ok(), c.ms(), c.ok() ? "" : " error=\"" + c.error() + "\"");
        calls.addLast(c);
        while (calls.size() > KEEP) {
            calls.removeFirst();
        }
        try {
            createPrivate(file);
            Files.writeString(file, JSON.writeValueAsString(c) + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.APPEND);
        } catch (IOException e) {
            AUDIT.warn("cannot append to {}: {}", file, e.getMessage());
        }
        try {
            Files.createDirectories(detailDir);
            Path f = detailDir.resolve(c.id() + ".json");
            createPrivate(f);
            Files.writeString(f, JSON.writeValueAsString(
                    new Detail(c.id(), PRETTY.writeValueAsString(request), response, error)), StandardCharsets.UTF_8);
            detailIds.addLast(c.id());
            while (detailIds.size() > KEEP_DETAILS) {
                Files.deleteIfExists(detailDir.resolve(detailIds.removeFirst() + ".json"));
            }
        } catch (IOException e) {
            AUDIT.warn("cannot write call details to {}: {}", detailDir, e.getMessage());
        }
    }

    private static String render(Object result) {
        String text;
        if (result instanceof String s) {
            text = s;
        } else {
            try {
                text = PRETTY.writeValueAsString(result);
            } catch (RuntimeException e) {
                text = String.valueOf(result);
            }
        }
        return text.length() > MAX_RESPONSE_CHARS
                ? text.substring(0, MAX_RESPONSE_CHARS) + "\n[... " + (text.length() - MAX_RESPONSE_CHARS)
                + " more characters not kept ...]"
                : text;
    }

    private static void createPrivate(Path f) throws IOException {
        Files.createDirectories(f.getParent());
        if (!Files.exists(f)) {
            try {
                Files.createFile(f, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException e) {
                Files.createFile(f);
            }
        }
    }

    private void load() {
        if (!Files.exists(file)) {
            return;
        }
        try {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            for (String line : lines.subList(Math.max(0, lines.size() - KEEP), lines.size())) {
                if (!line.isBlank()) {
                    try {
                        calls.addLast(JSON.readValue(line, Call.class));
                    } catch (RuntimeException e) {
                        // skip a damaged line, keep the rest
                    }
                }
            }
            // Keep the file from growing without bound: trim it to what we keep, at startup.
            if (lines.size() > KEEP * 2) {
                Files.write(file, lines.subList(lines.size() - KEEP, lines.size()), StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + file, e);
        }
    }

    private void loadDetails() {
        if (!Files.isDirectory(detailDir)) {
            return;
        }
        try (Stream<Path> files = Files.list(detailDir)) {
            List<Path> sorted = files.filter(p -> ID.matcher(p.getFileName().toString().replace(".json", "")).matches())
                    .sorted(Comparator.comparing(CallHistory::modified)).toList();
            int drop = Math.max(0, sorted.size() - KEEP_DETAILS);
            for (int i = 0; i < sorted.size(); i++) {
                if (i < drop) {
                    Files.deleteIfExists(sorted.get(i));
                } else {
                    detailIds.addLast(sorted.get(i).getFileName().toString().replace(".json", ""));
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + detailDir, e);
        }
    }

    private static FileTime modified(Path p) {
        try {
            return Files.getLastModifiedTime(p);
        } catch (IOException e) {
            return FileTime.fromMillis(0);
        }
    }

    private static String str(Object o) {
        return o == null ? null : o.toString();
    }

    private static String currentToken() {
        RequestAttributes attrs = RequestContextHolder.getRequestAttributes();
        Object name = attrs == null ? null
                : attrs.getAttribute(BearerTokenFilter.TOKEN_NAME_ATTR, RequestAttributes.SCOPE_REQUEST);
        return name == null ? "unknown" : name.toString();
    }

    private static long ms(long start) {
        return (System.nanoTime() - start) / 1_000_000;
    }
}
