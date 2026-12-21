package kong4j.admin;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import kong4j.dao.ApiError;
import kong4j.dao.Dao;
import kong4j.plugin.Plugin;
import kong4j.plugins.LoggingPlugins;
import kong4j.proxy.Balancer;
import kong4j.proxy.ProxyServer;
import kong4j.schema.Entities;
import kong4j.schema.EntityDef;
import kong4j.schema.Field;
import kong4j.store.Db;
import kong4j.store.Reader;
import kong4j.util.Hdr;
import kong4j.util.Http;
import kong4j.util.U;

/**
 * The Admin API. Paths, status codes, pagination and error bodies follow
 * Kong Gateway 3.x so that existing clients keep working.
 */
public final class AdminServer implements HttpHandler {
    /** Describes this node for GET /. */
    public static final class Info {
        public String version = "dev", kongVersion = "3.9.1", hostname = "", nodeId = U.uuid();
        public Map<String, Object> configuration = new LinkedHashMap<>();
        /** Returns normally when the database is reachable. */
        public Runnable ping;
    }

    private static final Logger LOG = Logger.getLogger("kong4j.admin");
    private final Dao dao;
    private final Db db;
    private final ProxyServer proxy;
    private final Info info;
    private final Auth auth;
    private final long started = System.currentTimeMillis() / 1000;
    private final Map<String, EntityDef> paths = new LinkedHashMap<>();

    public AdminServer(Dao dao, ProxyServer proxy, Info info, Auth auth) {
        this.dao = dao;
        this.db = dao.db;
        this.proxy = proxy;
        this.info = info;
        this.auth = auth;
        for (EntityDef e : Entities.all()) paths.put(e.path, e);
    }

    @Override
    public void handle(HttpExchange ex) {
        try {
            serve(ex, ex.getRequestURI().getRawPath());
        } finally {
            ex.close();
        }
    }

    /** Serves one Admin API request whose path (still percent-encoded) is rawPath. */
    void serve(HttpExchange ex, String rawPath) {
        Req r = new Req(ex, rawPath);
        r.out.set("Server", "kong4j/" + info.version);
        r.out.set("Access-Control-Allow-Origin", "*");
        try {
            try {
                if (r.method.equals("OPTIONS")) {
                    r.out.set("Access-Control-Allow-Methods", "GET, HEAD, PUT, PATCH, POST, DELETE");
                    r.out.set("Access-Control-Allow-Headers", "Content-Type, Kong-Admin-Token");
                    r.json(204, null);
                    return;
                }
                List<String> segs = r.segs;
                if (!segs.isEmpty() && segs.get(0).equals("auth")) {
                    auth.serve(r, segs.subList(1, segs.size()));
                    return;
                }
                auth.authorize(r);
                // Pick up writes made through other nodes before answering.
                try {
                    db.sync();
                } catch (Exception e) {
                    LOG.log(Level.WARNING, "datastore sync failed: " + e.getMessage());
                }
                route(r, new ArrayList<>(segs));
            } catch (ApiError e) {
                if (e.status >= 500) LOG.log(Level.SEVERE, "admin api error: " + e.getMessage());
                if (!r.sent) r.json(e.status, e.body());
            } catch (IOException e) {
                throw e;
            } catch (Exception e) {
                LOG.log(Level.SEVERE, "admin api error", e);
                if (!r.sent) r.message(500, "An unexpected error occurred");
            }
        } catch (IOException gone) {
            // the client went away
        }
    }

    private void route(Req r, List<String> segs) throws IOException {
        if (!segs.isEmpty() && segs.get(0).equals("default")) segs.remove(0); // the only workspace
        if (segs.size() >= 2 && segs.get(0).equals("rbac")) {
            segs.set(0, "rbac/" + segs.get(1));
            segs.remove(1);
        }
        if (segs.isEmpty()) {
            root(r);
            return;
        }
        if (special(r, segs)) return;
        EntityDef ent = paths.get(segs.get(0));
        if (ent == null) throw ApiError.notFound();
        if (segs.size() == 1) {
            collection(r, ent, null, null);
            return;
        }
        if (segs.size() == 2) {
            entity(r, ent, segs.get(1), null, null);
            return;
        }
        Map<String, Object> parent = find(db, ent, segs.get(1), null, null);
        if (parent == null) throw ApiError.notFound();
        // /routes/{route}/service style access to a referenced entity.
        Field f = ent.field(segs.get(2));
        if (f != null && Field.FOREIGN.equals(f.type) && segs.size() == 3) {
            String ref = U.refId(parent.get(f.name));
            if (ref.isEmpty()) throw ApiError.notFound();
            if (r.method.equals("DELETE") || r.method.equals("POST")) throw ApiError.message(405, "Method not allowed");
            entity(r, Entities.get(f.reference), ref, null, null);
            return;
        }
        if (ent.name.equals("upstreams") && upstreamRoutes(r, parent, segs.subList(2, segs.size()))) return;
        // /services/{service}/routes style access to children.
        EntityDef child = null;
        String field = null;
        for (EntityDef c : Entities.all()) {
            if (!segs.get(2).equals(c.nestedPath != null ? c.nestedPath : c.path)) continue;
            for (Field cf : c.fields) {
                if (Field.FOREIGN.equals(cf.type) && ent.name.equals(cf.reference)) {
                    child = c;
                    field = cf.name;
                }
            }
        }
        if (child == null || segs.size() > 4) throw ApiError.notFound();
        if (segs.size() == 3) collection(r, child, field, parent);
        else entity(r, child, segs.get(3), field, parent);
    }

    /** Resolves an entity by id or endpoint key, optionally scoped to a parent. */
    private Map<String, Object> find(Reader rd, EntityDef ent, String key, String parentField, Map<String, Object> parent) {
        Predicate<Map<String, Object>> belongs = e -> parent == null || U.refId(e.get(parentField)).equals(U.id(parent));
        if (U.isUuid(key)) {
            Map<String, Object> e = rd.get(ent.name, key.toLowerCase());
            if (e != null && belongs.test(e)) return e;
        }
        String k = ent.name.equals("acls") ? "group" : ent.endpointKey;
        if (k == null) return null;
        for (Map<String, Object> e : rd.list(ent.name)) if (key.equals(e.get(k)) && belongs.test(e)) return e;
        return null;
    }

    /** Adds computed attributes before an entity is returned. */
    private Map<String, Object> present(Reader rd, EntityDef ent, Map<String, Object> e) {
        if (!ent.name.equals("certificates")) return e;
        Map<String, Object> out = new LinkedHashMap<>(e);
        List<Object> snis = new ArrayList<>();
        for (Map<String, Object> sni : rd.list("snis")) if (U.refId(sni.get("certificate")).equals(U.id(e))) snis.add(sni.get("name"));
        out.put("snis", snis);
        return out;
    }

    /** Hashes admin tokens before they are stored; the returned function puts the plain token back into the response, once. */
    private Function<Map<String, Object>, Map<String, Object>> prepareSecrets(EntityDef ent, Map<String, Object> body) {
        if (!ent.name.equals("rbac_users")) return e -> e;
        String tok = U.str(body.get("user_token"));
        if (tok == null) {
            if (body.containsKey("user_token") || body.get("name") == null) return e -> e;
            tok = U.randomString(32);
        }
        if (tok.startsWith("sha256:")) return e -> e;
        String plain = tok;
        body.put("user_token", Auth.hashToken(plain));
        body.put("user_token_ident", plain.substring(0, Math.min(5, plain.length())));
        return e -> {
            Map<String, Object> out = new LinkedHashMap<>(e);
            out.put("user_token", plain);
            return out;
        };
    }

    private void collection(Req r, EntityDef ent, String parentField, Map<String, Object> parent) throws IOException {
        if (r.get()) {
            int size = 100;
            String sz = r.param("size");
            if (sz != null) {
                try {
                    size = Integer.parseInt(sz);
                } catch (NumberFormatException e) {
                    size = 0;
                }
                if (size < 1 || size > 1000) throw ApiError.invalidSize();
            }
            List<String> tags = null;
            boolean or = false;
            String tg = r.param("tags");
            if (tg != null) {
                if (ent.field("tags") == null) throw ApiError.message(400, "invalid option (tags: cannot be used with '" + ent.name + "')");
                or = tg.contains("/");
                tags = tg.isEmpty() ? null : List.of(tg.split(or ? "/" : ","));
            }
            Predicate<Map<String, Object>> match = parent == null ? null : e -> U.refId(e.get(parentField)).equals(U.id(parent));
            Dao.Page page = Dao.page(db, ent.name, match, size, r.param("offset"), tags, or);
            List<Object> data = new ArrayList<>();
            for (Map<String, Object> e : page.data()) data.add(present(db, ent, e));
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("data", data);
            resp.put("next", null);
            if (page.next() != null) {
                String next = r.path + "?offset=" + page.next() + (sz != null ? "&size=" + sz : "") + (tg != null && !tg.isEmpty() ? "&tags=" + java.net.URLEncoder.encode(tg, java.nio.charset.StandardCharsets.UTF_8) : "");
                resp.put("offset", page.next());
                resp.put("next", next.startsWith("/api/") ? next.substring(4) : next);
            }
            r.json(200, resp);
        } else if (r.method.equals("POST")) {
            Body.Parsed in = r.body();
            Map<String, Object> body = in.map();
            if (parent != null) body.put(parentField, U.obj("id", parent.get("id")));
            Function<Map<String, Object>, Map<String, Object>> reveal = prepareSecrets(ent, body);
            Object[] out = new Object[1];
            dao.tx(t -> out[0] = present(t, ent, t.insert(ent.name, body, in.lenient())));
            r.json(201, reveal.apply(U.map(out[0])));
        } else {
            throw ApiError.message(405, "Method not allowed");
        }
    }

    private void entity(Req r, EntityDef ent, String key, String parentField, Map<String, Object> parent) throws IOException {
        switch (r.method) {
            case "GET", "HEAD" -> {
                Map<String, Object> e = find(db, ent, key, parentField, parent);
                if (e == null) throw ApiError.notFound();
                r.json(200, present(db, ent, e));
            }
            case "PUT", "PATCH" -> {
                Body.Parsed in = r.body();
                Map<String, Object> body = in.map();
                if (parent != null) body.put(parentField, U.obj("id", parent.get("id")));
                Function<Map<String, Object>, Map<String, Object>> reveal = prepareSecrets(ent, body);
                Object[] out = new Object[1];
                dao.tx(t -> {
                    Map<String, Object> old = find(t, ent, key, parentField, parent), e;
                    if (r.method.equals("PATCH")) {
                        if (old == null) throw ApiError.notFound();
                        e = t.patch(ent.name, old, body, in.lenient());
                    } else {
                        if (U.isUuid(key)) body.put("id", key.toLowerCase());
                        else if (ent.endpointKey != null) body.put(ent.endpointKey, key);
                        else throw ApiError.notFound();
                        e = t.replace(ent.name, old, body, in.lenient());
                    }
                    out[0] = present(t, ent, e);
                });
                r.json(200, reveal.apply(U.map(out[0])));
            }
            case "DELETE" -> {
                dao.tx(t -> {
                    Map<String, Object> old = find(t, ent, key, parentField, parent);
                    if (old != null) t.delete(ent.name, U.id(old));
                });
                r.json(204, null);
            }
            default -> throw ApiError.message(405, "Method not allowed");
        }
    }

    /** The health and target endpoints of an upstream. */
    private boolean upstreamRoutes(Req r, Map<String, Object> up, List<String> segs) throws IOException {
        List<Map<String, Object>> targets = new ArrayList<>();
        for (Map<String, Object> t : db.list("targets")) if (U.refId(t.get("upstream")).equals(U.id(up))) targets.add(t);
        Balancer bal = proxy.upstream(U.id(up));
        if (segs.size() == 1 && segs.get(0).equals("health") && r.get()) {
            Map<String, String> health = bal == null ? Map.of() : bal.health();
            List<Object> data = new ArrayList<>();
            for (Map<String, Object> t : targets) {
                Map<String, Object> out = new LinkedHashMap<>(t);
                String st = health.getOrDefault(U.id(t), "HEALTHCHECKS_OFF");
                String target = U.strOr(t.get("target"), "");
                int i = target.lastIndexOf(':');
                String host = i < 0 ? target : target.substring(0, i);
                double port = i < 0 ? 0 : Double.parseDouble(target.substring(i + 1));
                out.put("health", st);
                out.put("data", U.obj("host", host, "port", port, "nodeWeight", t.get("weight"), "weight", U.obj("total", t.get("weight")),
                    "addresses", U.arr(U.obj("ip", host, "port", port, "health", st, "weight", t.get("weight")))));
                data.add(out);
            }
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("data", data);
            resp.put("next", null);
            resp.put("node_id", info.nodeId);
            r.json(200, resp);
            return true;
        }
        if (segs.size() == 2 && segs.get(0).equals("targets") && segs.get(1).equals("all") && r.get()) {
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("data", targets);
            resp.put("next", null);
            r.json(200, resp);
            return true;
        }
        if (segs.size() == 3 && segs.get(0).equals("targets") && (segs.get(2).equals("healthy") || segs.get(2).equals("unhealthy"))) {
            if (!r.method.equals("PUT") && !r.method.equals("POST")) throw ApiError.message(405, "Method not allowed");
            Map<String, Object> t = find(db, Entities.get("targets"), segs.get(1), "upstream", up);
            if (t == null || bal == null || !bal.setHealth(U.id(t), segs.get(2).equals("healthy"))) throw ApiError.notFound();
            r.json(204, null);
            return true;
        }
        return false;
    }

    private void root(Req r) throws IOException {
        if (!r.get()) throw ApiError.message(405, "Method not allowed");
        Map<String, Object> available = new LinkedHashMap<>();
        for (String n : Plugin.names()) available.put(n, U.obj("version", info.kongVersion, "priority", Plugin.get(n).priority));
        TreeSet<String> inUse = new TreeSet<>();
        for (Map<String, Object> p : db.list("plugins")) if (p.get("name") instanceof String n) inUse.add(n);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tagline", "Welcome to kong");
        out.put("version", info.kongVersion);
        out.put("edition", "community");
        out.put("kong4j_version", info.version);
        out.put("hostname", info.hostname);
        out.put("node_id", info.nodeId);
        out.put("lua_version", "none (Java " + Runtime.version().feature() + ")");
        out.put("configuration", info.configuration);
        out.put("plugins", U.obj("available_on_server", available, "enabled_in_cluster", new ArrayList<Object>(inUse)));
        out.put("pids", U.obj("master", ProcessHandle.current().pid(), "workers", U.arr(ProcessHandle.current().pid())));
        out.put("timers", U.obj("pending", 0, "running", 0));
        r.json(200, out);
    }

    private Map<String, Object> status() {
        boolean reachable = true;
        if (info.ping != null) {
            try {
                info.ping.run();
            } catch (RuntimeException e) {
                reachable = false;
            }
        }
        long used = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
        return U.obj(
            "server", U.obj("connections_accepted", proxy.requests.sum(), "connections_active", proxy.active.sum(), "connections_handled", proxy.requests.sum(),
                "connections_reading", 0, "connections_writing", proxy.active.sum(), "connections_waiting", 0, "total_requests", proxy.requests.sum()),
            "memory", U.obj("lua_shared_dicts", new LinkedHashMap<>(), "workers_lua_vms",
                U.arr(U.obj("pid", ProcessHandle.current().pid(), "http_allocated_gc", String.format("%.2f MiB", used / 1048576.0)))),
            "database", U.obj("reachable", reachable));
    }

    private String metrics() {
        return "# TYPE kong_datastore_reachable gauge\nkong_datastore_reachable 1\n# TYPE kong_nginx_requests_total gauge\nkong_nginx_requests_total " + proxy.requests.sum()
            + "\n# TYPE kong_nginx_connections_total gauge\nkong_nginx_connections_total{state=\"active\"} " + proxy.active.sum() + "\n" + LoggingPlugins.metrics();
    }

    /** The unauthenticated status listener: /status, /status/ready and /metrics. */
    public HttpHandler statusHandler() {
        return ex -> {
            try {
                Req r = new Req(ex, ex.getRequestURI().getRawPath());
                switch (r.path) {
                    case "/status" -> r.json(200, status());
                    case "/status/ready" -> r.message(200, "ready");
                    case "/metrics" -> r.send(200, "text/plain; version=0.0.4; charset=utf-8", metrics());
                    default -> r.message(404, "Not found");
                }
            } finally {
                ex.close();
            }
        };
    }

    private Map<String, Object> pluginSchema(String name) {
        Plugin.Def d = Plugin.get(name);
        if (d == null) throw ApiError.message(404, "No plugin named '" + name + "'");
        List<Object> fields = new ArrayList<>();
        fields.add(U.obj("protocols", U.obj("type", "set", "required", true, "default", U.arr("grpc", "grpcs", "http", "https"),
            "elements", U.obj("type", "string", "one_of", U.arr("grpc", "grpcs", "http", "https")))));
        if (d.noConsumer) fields.add(U.obj("consumer", U.obj("type", "foreign", "reference", "consumers", "eq", null)));
        Map<String, Object> config = U.obj("type", "record", "required", true);
        config.put("fields", Field.describe(d.fields));
        fields.add(Map.of("config", config));
        return Map.of("fields", fields);
    }

    private static final ApiError ROLLBACK = ApiError.message(200, "schema validation successful");

    private void validate(Req r, String kind) throws IOException {
        Body.Parsed in = r.body();
        if (kind.equals("rbac_users")) prepareSecrets(Entities.get(kind), in.map());
        try {
            dao.tx(t -> {
                t.insert(kind, in.map(), in.lenient());
                throw ROLLBACK;
            });
        } catch (ApiError e) {
            if (e != ROLLBACK) throw e;
        }
        r.message(200, "schema validation successful");
    }

    /** Every endpoint that is not plain entity CRUD. Returns false when the path is not one of them. */
    private boolean special(Req r, List<String> segs) throws IOException {
        int n = segs.size();
        switch (segs.get(0)) {
            case "status":
                if (n != 1) return false;
                r.json(200, status());
                return true;
            case "metrics":
                r.send(200, "text/plain; version=0.0.4; charset=utf-8", metrics());
                return true;
            case "endpoints": {
                TreeSet<String> out = new TreeSet<>(List.of("/", "/status", "/endpoints", "/metrics", "/tags", "/tags/{tags}", "/config", "/cache", "/cache/{key}",
                    "/schemas/{name}", "/schemas/{name}/validate", "/schemas/plugins/{name}", "/schemas/plugins/validate", "/plugins/enabled",
                    "/upstreams/{upstreams}/health", "/upstreams/{upstreams}/targets/all", "/upstreams/{upstreams}/targets/{targets}/healthy",
                    "/upstreams/{upstreams}/targets/{targets}/unhealthy"));
                for (EntityDef e : Entities.all()) {
                    out.add("/" + e.path);
                    out.add("/" + e.path + "/{" + e.name + "}");
                    for (Field f : e.fields) {
                        if (!Field.FOREIGN.equals(f.type)) continue;
                        EntityDef p = Entities.get(f.reference);
                        String seg = e.nestedPath != null ? e.nestedPath : e.path;
                        out.add("/" + p.path + "/{" + p.name + "}/" + seg);
                        out.add("/" + p.path + "/{" + p.name + "}/" + seg + "/{" + e.name + "}");
                        out.add("/" + e.path + "/{" + e.name + "}/" + f.name);
                    }
                }
                r.json(200, Map.of("data", new ArrayList<Object>(out)));
                return true;
            }
            case "tags": {
                List<Object> data = new ArrayList<>();
                for (String name : Entities.order()) {
                    for (Map<String, Object> e : db.list(name)) {
                        for (String t : U.strings(e.get("tags"))) {
                            if (n == 1 || t.equals(segs.get(1))) data.add(U.obj("entity_name", name, "entity_id", e.get("id"), "tag", t));
                        }
                    }
                }
                Map<String, Object> resp = new LinkedHashMap<>();
                resp.put("data", data);
                resp.put("next", null);
                r.json(200, resp);
                return true;
            }
            case "workspaces": {
                Map<String, Object> ws = U.obj("id", "00000000-0000-0000-0000-000000000000", "name", "default", "comment", null, "config", new LinkedHashMap<>(),
                    "meta", new LinkedHashMap<>(), "created_at", started);
                if (n == 1 && r.get()) {
                    Map<String, Object> resp = new LinkedHashMap<>();
                    resp.put("data", List.of(ws));
                    resp.put("next", null);
                    r.json(200, resp);
                } else if (n == 2 && r.get() && segs.get(1).equals("default")) {
                    r.json(200, ws);
                } else {
                    throw ApiError.notFound();
                }
                return true;
            }
            case "cache":
                if (!r.method.equals("DELETE")) throw ApiError.notFound();
                r.json(204, null);
                return true;
            case "plugins":
                if (n == 2 && segs.get(1).equals("enabled")) {
                    r.json(200, Map.of("enabled_plugins", new ArrayList<Object>(Plugin.names())));
                    return true;
                }
                if (n == 3 && segs.get(1).equals("schema")) {
                    r.json(200, pluginSchema(segs.get(2)));
                    return true;
                }
                return false;
            case "schemas":
                if (n == 3 && segs.get(1).equals("plugins") && segs.get(2).equals("validate") && r.method.equals("POST")) validate(r, "plugins");
                else if (n == 3 && segs.get(1).equals("plugins") && r.get()) r.json(200, pluginSchema(segs.get(2)));
                else if (n == 3 && segs.get(2).equals("validate") && r.method.equals("POST") && Entities.get(segs.get(1)) != null) validate(r, segs.get(1));
                else if (n == 2 && r.get() && Entities.get(segs.get(1)) != null) r.json(200, Map.of("fields", Field.describe(Entities.get(segs.get(1)).fields)));
                else throw ApiError.message(404, "No entity named '" + segs.get(n - 1) + "'");
                return true;
            case "config": {
                if (n != 1) return false;
                if (r.method.equals("GET")) {
                    r.json(200, Map.of("config", Body.toYaml(Declarative.export(db))));
                } else if (r.method.equals("POST")) {
                    Map<String, Object> body = r.body().map();
                    if (body.get("config") instanceof String raw) {
                        try {
                            body = Body.parseConfig(raw);
                        } catch (RuntimeException e) {
                            throw ApiError.message(400, "failed parsing declarative configuration: " + e.getMessage());
                        }
                    }
                    Map<String, Object> doc = body;
                    try {
                        dao.tx(t -> {
                            List<Map<String, Object>> keep = t.list("rbac_users");
                            Declarative.wipe(t);
                            // Importing a configuration must not lock the administrators out.
                            if (!doc.containsKey("rbac_users")) for (Map<String, Object> u : keep) t.tx.put("rbac_users", U.id(u), u);
                            Declarative.load(t, doc);
                        });
                    } catch (ApiError e) {
                        if (e.status == 400 || e.status == 409) {
                            e.name = "invalid declarative configuration";
                            e.code = 14;
                        }
                        throw e;
                    }
                    r.json(201, Declarative.export(db));
                } else {
                    throw ApiError.message(405, "Method not allowed");
                }
                return true;
            }
            default:
                return false;
        }
    }

    /** Serves the admin UI, with the Admin API under /api on the same origin so that the browser session cookie covers both. */
    public HttpHandler guiHandler() {
        return ex -> {
            try {
                String p = ex.getRequestURI().getRawPath();
                if (p.equals("/api") || p.startsWith("/api/")) {
                    serve(ex, p.length() == 4 ? "/" : p.substring(4));
                    return;
                }
                if (p.startsWith("/auth/")) {
                    serve(ex, p);
                    return;
                }
                Hdr h = new Hdr();
                h.set("X-Content-Type-Options", "nosniff");
                h.set("X-Frame-Options", "DENY");
                h.set("Referrer-Policy", "same-origin");
                h.set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
                h.set("Cache-Control", "no-cache");
                String file = p.equals("/") ? "index.html" : p.substring(1);
                String type = file.endsWith(".js") ? "text/javascript; charset=utf-8" : file.endsWith(".css") ? "text/css; charset=utf-8" : "text/html; charset=utf-8";
                byte[] body = null;
                if (file.matches("[A-Za-z0-9._-]+")) {
                    try (InputStream in = AdminServer.class.getResourceAsStream("/kong4j/ui/" + file)) {
                        if (in != null) body = in.readAllBytes();
                    }
                }
                if (body == null) {
                    h.set("Content-Type", "text/plain; charset=utf-8");
                    Http.send(ex, 404, h, "Not found".getBytes());
                    return;
                }
                h.set("Content-Type", type);
                Http.send(ex, 200, h, body);
            } finally {
                ex.close();
            }
        };
    }
}
