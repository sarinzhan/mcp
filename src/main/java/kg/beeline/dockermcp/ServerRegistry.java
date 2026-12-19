package kg.beeline.dockermcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import org.springframework.stereotype.Component;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Servers persisted to {dataDir}/servers.json (passwords inside are encrypted). */
@Component
public class ServerRegistry {

    private static final JsonMapper JSON = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();

    private final Path file;
    private final Map<String, ServerEntry> servers = new TreeMap<>();

    public ServerRegistry(DockerMcpProperties props) {
        this.file = props.dataDir().resolve("servers.json");
        load();
    }

    public synchronized List<ServerEntry> list() {
        return List.copyOf(servers.values());
    }

    public synchronized Optional<ServerEntry> find(String name) {
        return Optional.ofNullable(name == null ? null : servers.get(name));
    }

    /** Adds or replaces by name. When renaming, pass the old name so it is removed. */
    public synchronized void save(String oldName, ServerEntry entry) {
        if (oldName != null && !oldName.equals(entry.name())) {
            servers.remove(oldName);
        }
        servers.put(entry.name(), entry);
        persist();
    }

    public synchronized boolean delete(String name) {
        boolean removed = servers.remove(name) != null;
        if (removed) {
            persist();
        }
        return removed;
    }

    private void load() {
        if (!Files.exists(file)) {
            return;
        }
        try {
            List<ServerEntry> loaded = JSON.readValue(Files.readString(file), new TypeReference<List<ServerEntry>>() {
            });
            loaded.forEach(s -> servers.put(s.name(), s));
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + file, e);
        }
    }

    private void persist() {
        try {
            Files.createDirectories(file.getParent());
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            Files.deleteIfExists(tmp);
            try {
                Files.createFile(tmp, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException e) {
                Files.createFile(tmp);
            }
            Files.writeString(tmp, JSON.writeValueAsString(new ArrayList<>(servers.values())));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot write " + file, e);
        }
    }
}
