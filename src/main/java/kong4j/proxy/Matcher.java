package kong4j.proxy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import kong4j.plugin.Ctx;
import kong4j.util.U;

/**
 * One (route, path, host-kind) combination. A route with several paths
 * expands into several matchers so that each can be ordered by its own path,
 * as Kong's traditional router does.
 */
final class Matcher {
    record HostPattern(String exact, String suffix, String prefix, String port) {
        static HostPattern parse(String h) {
            h = h.toLowerCase();
            String port = "";
            int i = h.lastIndexOf(':');
            if (i > 0 && h.indexOf(']', i) < 0) {
                port = h.substring(i + 1);
                h = h.substring(0, i);
            }
            if (h.startsWith("*")) return new HostPattern(null, h.substring(1), null, port);
            if (h.endsWith("*")) return new HostPattern(null, null, h.substring(0, h.length() - 1), port);
            return new HostPattern(h, null, null, port);
        }

        boolean matches(String host, String p) {
            if (!port.isEmpty() && !port.equals(p)) return false;
            if (exact != null) return exact.equals(host);
            if (suffix != null) return host.length() > suffix.length() && host.endsWith(suffix);
            return host.length() > prefix.length() && host.startsWith(prefix);
        }
    }

    record HeaderCond(String name, List<String> values) {}

    Map<String, Object> route;
    String routeId;
    Service svc;
    Set<String> methods, snis;
    List<HostPattern> hosts;
    boolean hasPath, plainHttp, tls, stripPath, preserveHost, wildHost;
    String path = "";
    Pattern regex;
    List<HeaderCond> headers = new ArrayList<>();
    int redirectCode = 426, attrs, regexPriority;
    double createdAt;

    private Matcher copy() {
        Matcher m = new Matcher();
        m.route = route; m.routeId = routeId; m.svc = svc; m.methods = methods; m.snis = snis; m.plainHttp = plainHttp; m.tls = tls;
        m.stripPath = stripPath; m.preserveHost = preserveHost; m.headers = headers; m.redirectCode = redirectCode; m.attrs = attrs;
        m.regexPriority = regexPriority; m.createdAt = createdAt;
        return m;
    }

    static List<Matcher> build(List<Map<String, Object>> routes, Map<String, Service> services) {
        List<Matcher> out = new ArrayList<>();
        for (Map<String, Object> r : routes) {
            Matcher base = new Matcher();
            String sid = U.refId(r.get("service"));
            if (!sid.isEmpty()) {
                base.svc = services.get(sid);
                if (base.svc == null || !base.svc.enabled) continue;
            }
            base.route = r;
            base.routeId = U.id(r);
            for (String p : U.strings(r.get("protocols"))) {
                if (p.equals("http") || p.equals("grpc") || p.equals("ws")) base.plainHttp = true;
                if (p.equals("https") || p.equals("grpcs") || p.equals("wss")) base.tls = true;
            }
            if (!base.plainHttp && !base.tls) continue; // stream routes are not served by the HTTP proxy
            List<String> ms = U.strings(r.get("methods"));
            if (!ms.isEmpty()) {
                base.methods = new HashSet<>(ms);
                base.attrs++;
            }
            Map<String, Object> hs = U.map(r.get("headers"));
            if (hs != null && !hs.isEmpty()) {
                hs.forEach((name, vals) -> {
                    List<String> lower = new ArrayList<>();
                    for (String v : U.strings(vals)) lower.add(v.toLowerCase());
                    base.headers.add(new HeaderCond(name, lower));
                });
                base.attrs++;
            }
            List<String> sn = U.strings(r.get("snis"));
            if (!sn.isEmpty()) {
                base.snis = new HashSet<>();
                for (String s : sn) base.snis.add(s.toLowerCase());
                base.attrs++;
            }
            base.stripPath = U.bool(r.get("strip_path"));
            base.preserveHost = U.bool(r.get("preserve_host"));
            base.redirectCode = U.intOr(r.get("https_redirect_status_code"), 426);
            base.regexPriority = U.intOr(r.get("regex_priority"), 0);
            base.createdAt = U.dblOr(r.get("created_at"), 0);

            List<HostPattern> exact = new ArrayList<>(), wild = new ArrayList<>();
            for (String h : U.strings(r.get("hosts"))) {
                HostPattern hp = HostPattern.parse(h);
                (hp.exact != null ? exact : wild).add(hp);
            }
            List<List<HostPattern>> hostSets = new ArrayList<>();
            if (exact.isEmpty() && wild.isEmpty()) {
                hostSets.add(null);
            } else {
                base.attrs++;
                if (!exact.isEmpty()) hostSets.add(exact);
                if (!wild.isEmpty()) hostSets.add(wild);
            }
            List<String> paths = U.strings(r.get("paths"));
            if (!paths.isEmpty()) base.attrs++;
            else paths = List.of("");
            for (List<HostPattern> set : hostSets) {
                for (String p : paths) {
                    Matcher m = base.copy();
                    m.hosts = set;
                    m.wildHost = set != null && set.get(0).exact == null;
                    if (!p.isEmpty()) {
                        m.hasPath = true;
                        if (p.startsWith("~")) {
                            try {
                                m.regex = Pattern.compile(p.substring(1));
                            } catch (PatternSyntaxException e) {
                                continue;
                            }
                        } else {
                            m.path = p;
                        }
                    }
                    out.add(m);
                }
            }
        }
        out.sort(Comparator.<Matcher>comparingInt(m -> -m.attrs)
            .thenComparing(m -> m.wildHost)
            .thenComparingInt(m -> -m.headers.size())
            .thenComparing(m -> m.regex == null)
            .thenComparingInt(m -> m.regex != null ? -m.regexPriority : 0)
            .thenComparingInt(m -> m.regex == null ? -m.path.length() : 0)
            .thenComparingDouble(m -> m.createdAt)
            .thenComparing(m -> m.routeId));
        return out;
    }

    /** How much of the path the route consumed, or -1 when the request does not match. */
    int match(Ctx c, String host, String port) {
        if (methods != null && !methods.contains(c.method)) return -1;
        if (hosts != null) {
            boolean ok = false;
            for (HostPattern h : hosts) ok |= h.matches(host, port);
            if (!ok) return -1;
        }
        int n = 0;
        if (hasPath) {
            if (regex != null) {
                java.util.regex.Matcher mm = regex.matcher(c.path);
                if (!mm.lookingAt()) return -1;
                n = mm.end();
            } else {
                if (!c.path.startsWith(path)) return -1;
                n = path.length();
            }
        }
        for (HeaderCond hc : headers) {
            boolean ok = false;
            for (String got : c.headers.all(hc.name)) ok |= hc.values.contains(got.toLowerCase());
            if (!ok) return -1;
        }
        if (snis != null && (c.sni == null || !snis.contains(c.sni.toLowerCase()))) return -1;
        return n;
    }
}
