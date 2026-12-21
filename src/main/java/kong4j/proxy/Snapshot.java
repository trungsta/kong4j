package kong4j.proxy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import kong4j.plugin.Ctx;
import kong4j.plugin.Lookup;
import kong4j.plugin.Plugin;
import kong4j.util.Pem;
import kong4j.util.U;

/** An immutable, fully indexed view of the configuration that requests are served from without taking any locks. */
final class Snapshot implements Lookup {
    /** One loaded plugin entity. */
    static final class Inst {
        Map<String, Object> entity;
        Object handler;
        Plugin.Accesser access;
        Plugin.HeaderFilter headerFilter;
        Plugin.BodyFilter bodyFilter;
        Plugin.Logger logger;
    }

    record Scope(String route, String service, String consumer) {}

    /** All instances of one plugin, by scope. */
    static final class PluginSet {
        Plugin.Def def;
        Inst global;
        Map<Scope, Inst> scoped;
        boolean anyConsumer, anyRoute, anyService;

        /** The most specific instance for the request, using Kong's precedence order. */
        Inst pick(String route, String svc, String consumer) {
            if (scoped != null) {
                Inst in;
                if (consumer != null && anyConsumer) {
                    if (route != null && svc != null && (in = scoped.get(new Scope(route, svc, consumer))) != null) return in;
                    if (route != null && (in = scoped.get(new Scope(route, null, consumer))) != null) return in;
                    if (svc != null && (in = scoped.get(new Scope(null, svc, consumer))) != null) return in;
                }
                if (route != null && svc != null && anyRoute && anyService && (in = scoped.get(new Scope(route, svc, null))) != null) return in;
                if (consumer != null && anyConsumer && (in = scoped.get(new Scope(null, null, consumer))) != null) return in;
                if (route != null && anyRoute && (in = scoped.get(new Scope(route, null, null))) != null) return in;
                if (svc != null && anyService && (in = scoped.get(new Scope(null, svc, null))) != null) return in;
            }
            return global;
        }
    }

    record Hit(Matcher m, int n) {}

    record CertEntry(Map<String, Object> entity, Pem.Pair pair) {}

    static final int ROUTE_CACHE_MAX = 100_000;
    private static final Hit MISS = new Hit(null, 0);

    final Map<String, List<Map<String, Object>>> lists = new HashMap<>();
    List<Matcher> matchers = List.of();
    final Map<String, Service> services = new HashMap<>();
    final List<PluginSet> plugins = new ArrayList<>();
    final Map<String, Inst> insts = new HashMap<>();
    final Map<String, Balancer> balancers = new HashMap<>(), balancersByName = new HashMap<>();
    final Map<String, CertEntry> certsById = new HashMap<>();
    final Map<String, CertEntry> certsBySni = new HashMap<>(), wildcardCerts = new HashMap<>();
    boolean cacheable;
    private final ConcurrentHashMap<String, Hit> cache = new ConcurrentHashMap<>();
    private final AtomicInteger cacheSize = new AtomicInteger();
    private final ConcurrentHashMap<String, Map<String, List<Map<String, Object>>>> indexes = new ConcurrentHashMap<>();

    private Map<String, List<Map<String, Object>>> index(String kind, String field) {
        return indexes.computeIfAbsent(kind + "\u0000" + field, k -> {
            Map<String, List<Map<String, Object>>> m = new HashMap<>();
            for (Map<String, Object> e : lists.getOrDefault(kind, List.of())) {
                Object v = e.get(field);
                String key = v instanceof String s ? s : v instanceof Map<?, ?> ? U.refId(v) : null;
                if (key != null) m.computeIfAbsent(key, x -> new ArrayList<>(1)).add(e);
            }
            return m;
        });
    }

    @Override
    public Map<String, Object> entity(String kind, String id) { return by(kind, "id", id); }

    @Override
    public Map<String, Object> by(String kind, String field, String value) {
        List<Map<String, Object>> l = index(kind, field).get(value);
        return l == null ? null : l.get(0);
    }

    @Override
    public List<Map<String, Object>> allBy(String kind, String field, String value) {
        List<Map<String, Object>> l = index(kind, field).get(value);
        return l == null ? List.of() : l;
    }

    static String[] splitHostPort(String hostPort) {
        if (hostPort == null) return new String[] {"", ""};
        int i = hostPort.lastIndexOf(':');
        if (i > 0 && hostPort.indexOf(']', i) < 0) return new String[] {hostPort.substring(0, i), hostPort.substring(i + 1)};
        return new String[] {hostPort, ""};
    }

    /** The best matching route for a request. */
    Hit find(Ctx c) {
        String[] hp = splitHostPort(c.host);
        String host = hp[0].toLowerCase();
        String key = null;
        if (cacheable) {
            key = c.method + "\u0000" + host + "\u0000" + hp[1] + "\u0000" + c.path;
            Hit hit = cache.get(key);
            if (hit != null) return hit;
        }
        Hit found = MISS;
        for (Matcher m : matchers) {
            int n = m.match(c, host, hp[1]);
            if (n >= 0) {
                found = new Hit(m, n);
                break;
            }
        }
        if (cacheable && cacheSize.get() < ROUTE_CACHE_MAX && cache.putIfAbsent(key, found) == null) cacheSize.incrementAndGet();
        return found;
    }

    void sortPlugins() {
        plugins.sort(Comparator.<PluginSet>comparingInt(s -> -s.def.priority).thenComparing(s -> s.def.name));
    }
}
