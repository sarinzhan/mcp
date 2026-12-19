package kg.beeline.dockermcp;

import java.util.List;
import java.util.Map;

/** Null-safe accessors for the untyped JSON the Docker API returns. */
final class Json {

    private Json() {
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Map<String, ?> m, String key) {
        Object v = m == null ? null : m.get(key);
        return v instanceof Map<?, ?> ? (Map<String, Object>) v : Map.of();
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Map<String, ?> m, String key) {
        Object v = m == null ? null : m.get(key);
        return v instanceof List<?> ? (List<Object>) v : List.of();
    }

    static String str(Map<String, ?> m, String key) {
        Object v = m == null ? null : m.get(key);
        return v == null ? null : v.toString();
    }

    static boolean bool(Map<String, ?> m, String key) {
        return m != null && Boolean.TRUE.equals(m.get(key));
    }

    static String stripSlash(String name) {
        return name != null && name.startsWith("/") ? name.substring(1) : name;
    }
}
