package kg.beeline.dockermcp;

import java.security.Principal;
import java.time.Instant;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Admin UI: add, edit, test and remove SSH servers. Passwords are write-only: they are never shown again. */
@Controller
public class AdminController {

    private static final Logger AUDIT = LoggerFactory.getLogger("audit");

    private final ServerRegistry registry;
    private final SecretCipher cipher;
    private final SshDockerGateway gateway;
    private final SshRunner ssh;

    public AdminController(ServerRegistry registry, SecretCipher cipher, SshDockerGateway gateway, SshRunner ssh) {
        this.registry = registry;
        this.cipher = cipher;
        this.gateway = gateway;
        this.ssh = ssh;
    }

    /** What the page may show about a server: everything except the password. */
    public record ServerRow(String name, String host, int port, String username, boolean useSudo,
                            String hostKeyFingerprint, boolean verified, String addedAt) {
        static ServerRow of(ServerEntry s) {
            return new ServerRow(s.name(), s.host(), s.port(), s.username(), s.useSudo(), s.hostKeyFingerprint(),
                    s.verified(), s.addedAt());
        }
    }

    public record ServerForm(String originalName, String name, String host, int port, String username,
                             boolean useSudo) {
        static ServerForm empty() {
            return new ServerForm(null, "", "", 22, "", false);
        }
    }

    @GetMapping("/")
    String root() {
        return "redirect:/admin";
    }

    @GetMapping("/admin")
    String page(@RequestParam(required = false) String edit, Model model, Principal user) {
        List<ServerRow> rows = registry.list().stream().map(ServerRow::of).toList();
        model.addAttribute("servers", rows);
        model.addAttribute("user", user.getName());
        model.addAttribute("socksProxy", ssh.socksProxy());
        if (!model.containsAttribute("form")) {
            model.addAttribute("form", registry.find(edit)
                    .map(s -> new ServerForm(s.name(), s.name(), s.host(), s.port(), s.username(), s.useSudo()))
                    .orElse(ServerForm.empty()));
        }
        return "admin";
    }

    @PostMapping("/admin/servers")
    String save(@RequestParam(required = false) String originalName,
                @RequestParam String name,
                @RequestParam String host,
                @RequestParam(defaultValue = "22") int port,
                @RequestParam String username,
                @RequestParam(required = false) String password,
                @RequestParam(defaultValue = "false") boolean useSudo,
                RedirectAttributes flash, Principal user) {
        String orig = originalName == null || originalName.isBlank() ? null : originalName;
        name = name.strip().toLowerCase();
        host = host.strip();
        username = username.strip();
        var form = new ServerForm(orig, name, host, port, username, useSudo);

        var existing = orig == null ? null : registry.find(orig).orElse(null);
        String error = validate(orig, existing, name, host, port, username, password);
        if (error != null) {
            flash.addFlashAttribute("error", error);
            flash.addFlashAttribute("form", form);
            return "redirect:/admin";
        }

        String encrypted = password != null && !password.isEmpty() ? cipher.encrypt(password) : existing.encryptedPassword();
        // A different host, port or user is a different machine as far as trust goes: pin again.
        boolean sameTarget = existing != null && existing.host().equals(host) && existing.port() == port
                && existing.username().equals(username);
        String fingerprint = sameTarget ? existing.hostKeyFingerprint() : null;
        String addedAt = existing != null ? existing.addedAt() : Instant.now().toString();

        registry.save(orig, new ServerEntry(name, host, port, username, encrypted, useSudo, fingerprint, addedAt));
        ssh.closeConnection(name);
        if (orig != null) {
            ssh.closeConnection(orig);
        }
        AUDIT.info("admin={} action={} server={} target={}@{}:{} sudo={} passwordChanged={}", user.getName(),
                existing == null ? "add" : "update", name, username, host, port, useSudo,
                password != null && !password.isEmpty());
        flash.addFlashAttribute("message", "Saved '" + name + "'." + (fingerprint == null
                ? " Press Test to verify the connection and pin its host key; until then Claude cannot use it." : ""));
        return "redirect:/admin";
    }

    @PostMapping("/admin/servers/{name}/test")
    String test(@PathVariable String name, RedirectAttributes flash, Principal user) {
        var server = registry.find(name).orElse(null);
        if (server == null) {
            flash.addFlashAttribute("error", "No such server: " + name);
            return "redirect:/admin";
        }
        try {
            var r = gateway.testConnection(server);
            boolean firstContact = !server.verified();
            if (firstContact && r.hostKeyFingerprint() != null) {
                registry.save(name, server.withHostKeyFingerprint(r.hostKeyFingerprint()));
            }
            String pinned = firstContact
                    ? " Host key pinned: " + r.hostKeyFingerprint()
                    + " (check it matches `ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub` on the server)."
                    : "";
            if (r.exitCode() == 0) {
                flash.addFlashAttribute("message", "'" + name + "' OK: SSH works, Docker " + r.stdout().strip() + "."
                        + pinned);
            } else {
                String err = (r.stderr().isBlank() ? r.stdout() : r.stderr()).strip();
                flash.addFlashAttribute("error", "'" + name + "': SSH works but docker failed: "
                        + err.substring(0, Math.min(400, err.length()))
                        + " The SSH user needs docker access (docker group), or enable sudo." + pinned);
            }
            AUDIT.info("admin={} action=test server={} exit={} pinned={}", user.getName(), name, r.exitCode(),
                    firstContact ? r.hostKeyFingerprint() : "unchanged");
        } catch (RemoteCommandException e) {
            flash.addFlashAttribute("error", e.getMessage());
            AUDIT.warn("admin={} action=test server={} failed: {}", user.getName(), name, e.getMessage());
        }
        return "redirect:/admin";
    }

    @PostMapping("/admin/servers/{name}/reset-host-key")
    String resetHostKey(@PathVariable String name, RedirectAttributes flash, Principal user) {
        registry.find(name).ifPresent(s -> {
            registry.save(name, s.withHostKeyFingerprint(null));
            ssh.closeConnection(name);
            AUDIT.info("admin={} action=reset-host-key server={} old={}", user.getName(), name, s.hostKeyFingerprint());
        });
        flash.addFlashAttribute("message", "Host key for '" + name + "' cleared. Press Test to pin the new one.");
        return "redirect:/admin";
    }

    @PostMapping("/admin/servers/{name}/delete")
    String delete(@PathVariable String name, RedirectAttributes flash, Principal user) {
        if (registry.delete(name)) {
            ssh.closeConnection(name);
            AUDIT.info("admin={} action=delete server={}", user.getName(), name);
            flash.addFlashAttribute("message", "Removed '" + name + "'.");
        }
        return "redirect:/admin";
    }

    private String validate(String orig, ServerEntry existing, String name, String host, int port, String username,
                            String password) {
        if (orig != null && existing == null) {
            return "The server you were editing no longer exists.";
        }
        if (!ServerEntry.NAME.matcher(name).matches()) {
            return "Name: lowercase letters, digits, '.', '_' or '-' (max 63), starting with a letter or digit.";
        }
        if (!name.equals(orig) && registry.find(name).isPresent()) {
            return "A server named '" + name + "' already exists.";
        }
        if (!ServerEntry.HOST.matcher(host).matches()) {
            return "Host must be a hostname or IP address.";
        }
        if (port < 1 || port > 65535) {
            return "Port must be between 1 and 65535.";
        }
        if (!ServerEntry.USER.matcher(username).matches()) {
            return "Username may contain letters, digits, '.', '_' and '-' (max 32).";
        }
        if (existing == null && (password == null || password.isEmpty())) {
            return "Password is required for a new server.";
        }
        return null;
    }
}
