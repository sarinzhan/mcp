package kg.beeline.dockermcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import org.springframework.stereotype.Component;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * MCP access tokens. The token from .env (MCP_AUTH_TOKEN) always works and cannot be revoked here; tokens created in
 * the admin UI are kept in {dataDir}/tokens.json as SHA-256 hashes only, so the plain token is shown once, at
 * creation, and never again.
 */
@Component
public class TokenStore {

    public static final String ENV_TOKEN_NAME = "default (.env)";
    public static final Pattern NAME = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9 _.@-]{0,39}$");
    static final String PREFIX = "dmcp_";
    private static final Duration LAST_USED_PERSIST_EVERY = Duration.ofMinutes(5);

    private static final JsonMapper JSON = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** One stored token. {@code hash} is hex SHA-256 of the plain token; {@code hint} is its first characters. */
    public record Token(String id, String name, String hash, String hint, String createdAt, String lastUsedAt) {
        Token withLastUsedAt(String t) {
            return new Token(id, name, hash, hint, createdAt, t);
        }
    }

    /** A token just created: the only time the plain value exists outside the client. */
    public record Created(Token token, String plain) {
    }

    private final Path file;
    private final byte[] envToken;
    private final Map<String, Token> byHash = new LinkedHashMap<>();
    private volatile Instant envLastUsed;

    public TokenStore(DockerMcpProperties props) {
        this.file = props.dataDir().resolve("tokens.json");
        this.envToken = props.authToken().getBytes(StandardCharsets.UTF_8);
        load();
    }

    /** The name of the token, or empty if it is not valid. */
    public Optional<String> authenticate(String given) {
        if (given == null || given.isEmpty()) {
            return Optional.empty();
        }
        if (MessageDigest.isEqual(envToken, given.getBytes(StandardCharsets.UTF_8))) {
            envLastUsed = Instant.now();
            return Optional.of(ENV_TOKEN_NAME);
        }
        if (!given.startsWith(PREFIX)) {
            return Optional.empty();
        }
        String hash = sha256(given);
        synchronized (this) {
            Token t = byHash.get(hash);
            if (t == null) {
                return Optional.empty();
            }
            Instant now = Instant.now();
            boolean persist = t.lastUsedAt() == null
                    || Instant.parse(t.lastUsedAt()).plus(LAST_USED_PERSIST_EVERY).isBefore(now);
            if (persist) {
                byHash.put(hash, t.withLastUsedAt(now.toString()));
                persist();
            }
            return Optional.of(t.name());
        }
    }

    public synchronized List<Token> list() {
        return byHash.values().stream().sorted(Comparator.comparing(Token::createdAt).reversed()).toList();
    }

    public Instant envLastUsed() {
        return envLastUsed;
    }

    public synchronized Created create(String name) {
        name = name == null ? "" : name.strip();
        if (!NAME.matcher(name).matches()) {
            throw new IllegalArgumentException(
                    "Name: 1-40 letters, digits, spaces, '.', '_', '@' or '-', starting with a letter or digit.");
        }
        String finalName = name;
        if (finalName.equalsIgnoreCase(ENV_TOKEN_NAME)
                || byHash.values().stream().anyMatch(t -> t.name().equalsIgnoreCase(finalName))) {
            throw new IllegalArgumentException("A token named '" + name + "' already exists.");
        }
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        String plain = PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        var t = new Token(UUID.randomUUID().toString(), name, sha256(plain), plain.substring(0, PREFIX.length() + 4),
                Instant.now().toString(), null);
        byHash.put(t.hash(), t);
        persist();
        return new Created(t, plain);
    }

    /** Removes the token; the next request that carries it is refused. */
    public synchronized Optional<Token> revoke(String id) {
        var t = byHash.values().stream().filter(x -> x.id().equals(id)).findFirst();
        t.ifPresent(x -> {
            byHash.remove(x.hash());
            persist();
        });
        return t;
    }

    static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void load() {
        if (!Files.exists(file)) {
            return;
        }
        try {
            List<Token> loaded = JSON.readValue(Files.readString(file), new TypeReference<List<Token>>() {
            });
            loaded.forEach(t -> byHash.put(t.hash(), t));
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
            Files.writeString(tmp, JSON.writeValueAsString(new ArrayList<>(byHash.values())));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot write " + file, e);
        }
    }
}
