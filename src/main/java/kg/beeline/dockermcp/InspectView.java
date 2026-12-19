package kg.beeline.dockermcp;

import static kg.beeline.dockermcp.Json.bool;
import static kg.beeline.dockermcp.Json.list;
import static kg.beeline.dockermcp.Json.map;
import static kg.beeline.dockermcp.Json.str;
import static kg.beeline.dockermcp.Json.stripSlash;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds a curated view of `docker inspect` output. It is an allowlist of fields, not a copy:
 * environment variable values are always redacted, since they routinely hold passwords and tokens.
 */
final class InspectView {

    static final String REDACTED = "***";

    private InspectView() {
    }

    static Map<String, Object> of(Map<String, Object> raw) {
        var config = map(raw, "Config");
        var host = map(raw, "HostConfig");
        var state = map(raw, "State");

        var out = new LinkedHashMap<String, Object>();
        out.put("id", str(raw, "Id"));
        out.put("name", stripSlash(str(raw, "Name")));
        out.put("image", str(config, "Image"));
        out.put("imageId", str(raw, "Image"));
        out.put("created", str(raw, "Created"));
        out.put("status", str(state, "Status"));
        out.put("restartCount", raw.get("RestartCount"));

        var cfg = new LinkedHashMap<String, Object>();
        cfg.put("entrypoint", config.get("Entrypoint"));
        cfg.put("cmd", config.get("Cmd"));
        cfg.put("workingDir", str(config, "WorkingDir"));
        cfg.put("user", str(config, "User"));
        cfg.put("tty", bool(config, "Tty"));
        cfg.put("exposedPorts", map(config, "ExposedPorts").keySet());
        cfg.put("env", redactEnv(list(config, "Env")));
        cfg.put("labels", map(config, "Labels"));
        cfg.put("healthcheck", config.get("Healthcheck"));
        out.put("config", cfg);

        var hc = new LinkedHashMap<String, Object>();
        hc.put("restartPolicy", host.get("RestartPolicy"));
        hc.put("networkMode", str(host, "NetworkMode"));
        hc.put("portBindings", host.get("PortBindings"));
        hc.put("memoryBytes", host.get("Memory"));
        hc.put("nanoCpus", host.get("NanoCpus"));
        hc.put("privileged", bool(host, "Privileged"));
        hc.put("readonlyRootfs", bool(host, "ReadonlyRootfs"));
        hc.put("logDriver", str(map(host, "LogConfig"), "Type"));
        out.put("hostConfig", hc);

        var mounts = new ArrayList<Map<String, Object>>();
        for (Object o : list(raw, "Mounts")) {
            if (o instanceof Map<?, ?> m) {
                @SuppressWarnings("unchecked")
                var mm = (Map<String, Object>) m;
                var v = new LinkedHashMap<String, Object>();
                v.put("type", str(mm, "Type"));
                v.put("source", str(mm, "Source"));
                v.put("destination", str(mm, "Destination"));
                v.put("readWrite", bool(mm, "RW"));
                mounts.add(v);
            }
        }
        out.put("mounts", mounts);

        var networks = new LinkedHashMap<String, Object>();
        map(map(raw, "NetworkSettings"), "Networks").forEach((name, n) -> {
            @SuppressWarnings("unchecked")
            var nm = n instanceof Map<?, ?> ? (Map<String, Object>) n : Map.<String, Object>of();
            var v = new LinkedHashMap<String, Object>();
            v.put("ipAddress", str(nm, "IPAddress"));
            v.put("gateway", str(nm, "Gateway"));
            v.put("aliases", nm.get("Aliases"));
            networks.put(name, v);
        });
        out.put("networks", networks);
        return out;
    }

    static List<String> redactEnv(List<Object> env) {
        var out = new ArrayList<String>(env.size());
        for (Object e : env) {
            String s = String.valueOf(e);
            int eq = s.indexOf('=');
            out.add((eq < 0 ? s : s.substring(0, eq)) + "=" + REDACTED);
        }
        return out;
    }
}
