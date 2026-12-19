package kg.beeline.dockermcp;

import java.security.Principal;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Objects;
import java.util.TreeSet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Admin UI: MCP access tokens (create, revoke) and the history of MCP tool calls. */
@Controller
public class AccessController {

    private static final Logger AUDIT = LoggerFactory.getLogger("audit");
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());
    private static final int PAGE = 500;

    private final TokenStore tokens;
    private final CallHistory history;

    public AccessController(TokenStore tokens, CallHistory history) {
        this.tokens = tokens;
        this.history = history;
    }

    public record TokenRow(String id, String name, String hint, String created, String lastUsed, boolean revocable) {
    }

    public record CallRow(String id, String when, String token, String tool, String server, String container,
                          String args, boolean ok, String error, long ms, boolean hasDetail) {
    }

    @GetMapping("/admin/tokens")
    String tokens(Model model, Principal user) {
        var rows = new java.util.ArrayList<TokenRow>();
        rows.add(new TokenRow(null, TokenStore.ENV_TOKEN_NAME, "MCP_AUTH_TOKEN", "from .env",
                fmt(tokens.envLastUsed()), false));
        tokens.list().forEach(t -> rows.add(new TokenRow(t.id(), t.name(), t.hint() + "…", fmt(t.createdAt()),
                fmt(t.lastUsedAt()), true)));
        model.addAttribute("tokens", rows);
        model.addAttribute("user", user.getName());
        return "tokens";
    }

    @PostMapping("/admin/tokens")
    String create(@RequestParam String name, RedirectAttributes flash, Principal user) {
        try {
            var c = tokens.create(name);
            AUDIT.info("admin={} action=create-token token=\"{}\" hint={}", user.getName(), c.token().name(),
                    c.token().hint());
            flash.addFlashAttribute("newToken", c.plain());
            flash.addFlashAttribute("newTokenName", c.token().name());
        } catch (IllegalArgumentException e) {
            flash.addFlashAttribute("error", e.getMessage());
            flash.addFlashAttribute("draftName", name);
        }
        return "redirect:/admin/tokens";
    }

    @PostMapping("/admin/tokens/{id}/revoke")
    String revoke(@PathVariable String id, RedirectAttributes flash, Principal user) {
        tokens.revoke(id).ifPresentOrElse(t -> {
            AUDIT.info("admin={} action=revoke-token token=\"{}\" hint={}", user.getName(), t.name(), t.hint());
            flash.addFlashAttribute("message", "Revoked '" + t.name() + "'. Clients using it are refused from now on.");
        }, () -> flash.addFlashAttribute("error", "That token no longer exists."));
        return "redirect:/admin/tokens";
    }

    @GetMapping("/admin/history")
    String history(@RequestParam(required = false) String token,
                   @RequestParam(required = false) String tool,
                   @RequestParam(required = false) String server,
                   @RequestParam(defaultValue = "false") boolean errors,
                   Model model, Principal user) {
        List<CallHistory.Call> all = history.recent();
        var filtered = all.stream()
                .filter(c -> blank(token) || token.equals(c.token()))
                .filter(c -> blank(tool) || tool.equals(c.tool()))
                .filter(c -> blank(server) || server.equals(c.server()))
                .filter(c -> !errors || !c.ok())
                .toList();
        model.addAttribute("calls", filtered.stream().limit(PAGE)
                .map(this::row)
                .toList());
        model.addAttribute("matched", filtered.size());
        model.addAttribute("total", all.size());
        model.addAttribute("kept", CallHistory.KEEP);
        model.addAttribute("page", PAGE);
        model.addAttribute("tokenNames", values(all.stream().map(CallHistory.Call::token).toList()));
        model.addAttribute("toolNames", values(all.stream().map(CallHistory.Call::tool).toList()));
        model.addAttribute("serverNames", values(all.stream().map(CallHistory.Call::server).toList()));
        model.addAttribute("fToken", token);
        model.addAttribute("fTool", tool);
        model.addAttribute("fServer", server);
        model.addAttribute("fErrors", errors);
        model.addAttribute("user", user.getName());
        return "history";
    }

    @GetMapping("/admin/history/{id}")
    String call(@PathVariable String id, Model model, Principal user) {
        model.addAttribute("call", history.find(id).map(this::row).orElse(null));
        model.addAttribute("detail", history.detail(id).orElse(null));
        model.addAttribute("keptDetails", CallHistory.KEEP_DETAILS);
        model.addAttribute("user", user.getName());
        return "history-call";
    }

    private CallRow row(CallHistory.Call c) {
        return new CallRow(c.id(), fmt(c.time()), c.token(), c.tool(), c.server(), c.container(), c.args(), c.ok(),
                c.error(), c.ms(), history.hasDetail(c.id()));
    }

    private static List<String> values(List<String> xs) {
        return List.copyOf(new TreeSet<>(xs.stream().filter(Objects::nonNull).toList()));
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    private static String fmt(String iso) {
        return iso == null ? "never" : WHEN.format(Instant.parse(iso));
    }

    private static String fmt(Instant t) {
        return t == null ? "not since restart" : WHEN.format(t);
    }
}
