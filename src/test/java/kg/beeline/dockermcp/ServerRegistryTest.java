package kg.beeline.dockermcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ServerRegistryTest {

    @TempDir
    Path dir;

    @Test
    void persistsEncryptedAndReloads() throws Exception {
        var props = TestProps.props(dir, ".*");
        var cipher = new SecretCipher(props);
        var reg = new ServerRegistry(props);
        reg.save(null, new ServerEntry("prod-1", "10.0.0.5", 22, "deploy", cipher.encrypt("hunter2"), false, null, "t"));
        reg.save(null, new ServerEntry("prod-2", "10.0.0.6", 2222, "deploy", cipher.encrypt("x"), true, "SHA256:abc", "t"));

        Path file = dir.resolve("servers.json");
        assertThat(Files.readString(file)).contains("prod-1", "10.0.0.5").doesNotContain("hunter2");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------");

        var reloaded = new ServerRegistry(props);
        assertThat(reloaded.list()).extracting(ServerEntry::name).containsExactly("prod-1", "prod-2");
        var p2 = reloaded.find("prod-2").orElseThrow();
        assertThat(p2.useSudo()).isTrue();
        assertThat(p2.verified()).isTrue();
        assertThat(cipher.decrypt(reloaded.find("prod-1").orElseThrow().encryptedPassword())).isEqualTo("hunter2");
    }

    @Test
    void renameAndDelete() {
        var props = TestProps.props(dir, ".*");
        var reg = new ServerRegistry(props);
        var e = new ServerEntry("a", "h", 22, "u", "v1:x", false, null, "t");
        reg.save(null, e);
        reg.save("a", new ServerEntry("b", "h", 22, "u", "v1:x", false, null, "t"));
        assertThat(reg.list()).extracting(ServerEntry::name).containsExactly("b");
        assertThat(reg.delete("b")).isTrue();
        assertThat(new ServerRegistry(props).list()).isEmpty();
    }
}
