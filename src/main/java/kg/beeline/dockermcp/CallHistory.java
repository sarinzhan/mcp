package kg.beeline.dockermcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import tools.jackson.databind.json.JsonMapper;

/**
 * Every MCP tool call: when, with which token, what, and whether it worked. The newest {@value #KEEP} stay in
 * memory for the admin UI and are appended to {dataDir}/history.jsonl, so they survive a restart.
 */
@Component
public class CallHistory {

    static final int KEEP = 2000;
    private static final Logger AUDIT = LoggerFactory.getLogger("audit");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final int MAX_ERROR = 500;

    public record Call(String time, String token, String tool, String server, String container, String args,
                       boolean ok, String error, long ms) {
    }

    private final Path file;
    private final Deque<Call> calls = new ArrayDeque<>();

    public CallHistory(DockerMcpProperties props) {
        this.file = props.dataDir().resolve("history.jsonl");
        load();
    }

    /** Runs one tool call and records it, whether it returns or throws. */
    public <T> T record(String tool, String server, String container, Map<String, Object> args, Supplier<T> body) {
        long start = System.nanoTime();
        String token = currentToken();
        String argText = args.entrySet().stream()
                .filter(e -> e.getValue() != null)
                .map(e -> e.getKey() + "=" + e.getValue())
                .collect(Collectors.joining(" "));
        try {
            T result = body.get();
            add(new Call(Instant.now().toString(), token, tool, server, container, argText, true, null, ms(start)));
            return result;
        } catch (RuntimeException e) {
            String msg = String.valueOf(e.getMessage()).strip();
            add(new Call(Instant.now().toString(), token, tool, server, container, argText, false,
                    msg.length() > MAX_ERROR ? msg.substring(0, MAX_ERROR) + "..." : msg, ms(start)));
            throw e;
        }
    }

    /** Newest first. */
    public synchronized List<Call> recent() {
        List<Call> out = new ArrayList<>(calls);
        return out.reversed();
    }

    private synchronized void add(Call c) {
        AUDIT.info("tool={} token=\"{}\" server={} container={} args=\"{}\" ok={} ms={}{}", c.tool(), c.token(),
                c.server(), c.container(), c.args(), c.ok(), c.ms(), c.ok() ? "" : " error=\"" + c.error() + "\"");
        calls.addLast(c);
        while (calls.size() > KEEP) {
            calls.removeFirst();
        }
        try {
            Files.createDirectories(file.getParent());
            if (!Files.exists(file)) {
                try {
                    Files.createFile(file, PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------")));
                } catch (UnsupportedOperationException e) {
                    Files.createFile(file);
                }
            }
            Files.writeString(file, JSON.writeValueAsString(c) + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.APPEND);
        } catch (IOException e) {
            AUDIT.warn("cannot append to {}: {}", file, e.getMessage());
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
