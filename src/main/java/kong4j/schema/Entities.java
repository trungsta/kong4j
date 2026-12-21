package kong4j.schema;

import static kong4j.schema.Field.*;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import kong4j.schema.EntityDef.Problems;
import kong4j.util.U;

/** The registry of entities, modelled on Kong Gateway 3.x. */
public final class Entities {
    private Entities() {}

    private static final Map<String, EntityDef> BY_NAME = new LinkedHashMap<>();

    public static EntityDef get(String name) { return BY_NAME.get(name); }

    /** Entity names, parents first. */
    public static List<String> order() { return new ArrayList<>(BY_NAME.keySet()); }

    public static Iterable<EntityDef> all() { return BY_NAME.values(); }

    public static synchronized void register(EntityDef e) { BY_NAME.put(e.name, e); }

    private static final String[] PROTOCOLS = {"grpc", "grpcs", "http", "https", "tcp", "tls", "tls_passthrough", "udp", "ws", "wss"};
    private static final String[] HASH_ON = {"none", "consumer", "ip", "header", "cookie", "path", "query_arg", "uri_capture"};

    private static Field tags() { return strSet("tags"); }
    private static Field timeout(String n) { return integer(n).def(60000).between(1, 2147483646); }
    private static Field statuses(String n, int... def) {
        Field f = new Field(n, ARRAY).of(new Field(null, INTEGER).between(100, 999));
        List<Object> d = new ArrayList<>();
        for (int x : def) d.add((double) x);
        return f.def(d);
    }
    private static Field count(String n) { return integer(n).def(0).between(0, 255); }

    private static boolean nonEmpty(Object v) {
        if (v == null) return false;
        if (v instanceof List<?> l) return !l.isEmpty();
        if (v instanceof Map<?, ?> m) return !m.isEmpty();
        return true;
    }

    private static String validPath(Object v) {
        String s = (String) v;
        if (s.startsWith("~")) {
            try {
                Pattern.compile(s.substring(1));
                return null;
            } catch (PatternSyntaxException e) {
                return "invalid regex: '" + s.substring(1) + "' (" + e.getDescription() + ")";
            }
        }
        if (!s.startsWith("/")) return "should start with: / (fixed path) or ~/ (regex path)";
        if (s.contains("//")) return "must not have empty segments";
        return null;
    }

    private static Field healthchecks() {
        Field type = str("type").def("http").oneOf("tcp", "http", "https", "grpc", "grpcs");
        Field interval = num("interval").def(0).between(0, 65535);
        return record("healthchecks",
            record("active", type, num("timeout").def(1).between(0, 65535), integer("concurrency").def(10).between(1, 2147483648d),
                str("http_path").def("/"), bool("https_verify_certificate", true), str("https_sni"),
                map("headers", new Field(null, ARRAY).of(new Field(null, STRING))),
                record("healthy", interval, count("successes"), statuses("http_statuses", 200, 302)).req(),
                record("unhealthy", interval, count("tcp_failures"), count("timeouts"), count("http_failures"),
                    statuses("http_statuses", 429, 404, 500, 501, 502, 503, 504, 505)).req()).req(),
            record("passive", type,
                record("healthy", count("successes"),
                    statuses("http_statuses", 200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 300, 301, 302, 303, 304, 305, 306, 307, 308)).req(),
                record("unhealthy", count("tcp_failures"), count("timeouts"), count("http_failures"), statuses("http_statuses", 429, 500, 503)).req()).req(),
            num("threshold").def(0).between(0, 100)).req();
    }

    private static void cred(String name, String path, String nested, String key, Field... fields) {
        EntityDef e = new EntityDef(name).path(path).key(key);
        e.nestedPath = nested;
        e.with(str("id").auto("uuid"), integer("created_at").auto("created_at"), foreign("consumer", "consumers").req().cascade());
        e.with(fields).with(tags());
        register(e);
    }

    static {
        register(new EntityDef("certificates").base().with(str("cert").req().secret(), str("key").req().secret(),
            str("cert_alt").secret(), str("key_alt").secret(), tags()));
        register(new EntityDef("ca_certificates").base().with(str("cert").req(), str("cert_digest").unique(), tags()));
        register(new EntityDef("snis").key("name").base().with(str("name").req().unique(),
            foreign("certificate", "certificates").req().cascade(), tags()));

        register(new EntityDef("services").key("name").base().with(
            str("name").unique(), integer("retries").def(5).between(0, 32767), str("protocol").req().def("http").oneOf(PROTOCOLS),
            str("host").req(), integer("port").req().def(80).between(0, 65535),
            str("path").check(v -> ((String) v).startsWith("/") ? null : "should start with: /"),
            timeout("connect_timeout"), timeout("write_timeout"), timeout("read_timeout"), tags(),
            foreign("client_certificate", "certificates"), bool("tls_verify"), integer("tls_verify_depth").between(0, 64),
            new Field("ca_certificates", ARRAY).of(new Field(null, STRING).uuid()), bool("enabled", true).req()
        ).transform(in -> {
            if (!(in.get("url") instanceof String raw)) return;
            in.remove("url");
            URI u;
            try {
                u = URI.create(raw);
            } catch (IllegalArgumentException e) {
                return;
            }
            if (u.getHost() == null || u.getScheme() == null) return;
            String scheme = u.getScheme();
            in.put("protocol", scheme);
            in.put("host", u.getHost());
            boolean tls = scheme.equals("https") || scheme.equals("grpcs") || scheme.equals("wss") || scheme.equals("tls");
            in.put("port", (double) (u.getPort() > 0 ? u.getPort() : tls ? 443 : 80));
            String p = u.getRawPath();
            in.put("path", p == null || p.isEmpty() ? null : p);
        }));

        register(new EntityDef("routes").key("name").base().with(
            str("name").unique(),
            new Field("protocols", SET).of(new Field(null, STRING).oneOf(PROTOCOLS)).req().def(List.of("http", "https")).lenMin(1),
            new Field("methods", SET).of(new Field(null, STRING).check(v -> v.equals(((String) v).toUpperCase()) ? null : "invalid value: " + v)),
            strArr("hosts"), new Field("paths", ARRAY).of(new Field(null, STRING).check(Entities::validPath)),
            map("headers", new Field(null, ARRAY).of(new Field(null, STRING))),
            integer("https_redirect_status_code").req().def(426).check(v -> {
                int c = (int) (double) v;
                return c == 426 || c == 301 || c == 302 || c == 307 || c == 308 ? null : "expected one of: 426, 301, 302, 307, 308";
            }),
            integer("regex_priority").def(0), bool("strip_path", true).req(), str("path_handling").def("v0").oneOf("v0", "v1"),
            bool("preserve_host", false).req(), bool("request_buffering", true).req(), bool("response_buffering", true).req(),
            strSet("snis"),
            new Field("sources", SET).of(record(null, str("ip"), integer("port").between(0, 65535))),
            new Field("destinations", SET).of(record(null, str("ip"), integer("port").between(0, 65535))),
            tags(), foreign("service", "services")
        ).check(doc -> {
            List<String> protos = U.strings(doc.get("protocols"));
            boolean http = false;
            for (String p : List.of("http", "https", "grpc", "grpcs", "ws", "wss")) http |= protos.contains(p);
            if (!http) return null;
            boolean ok = nonEmpty(doc.get("methods")) || nonEmpty(doc.get("hosts")) || nonEmpty(doc.get("headers")) || nonEmpty(doc.get("paths"));
            boolean tls = protos.contains("https") || protos.contains("grpcs");
            if (ok || (tls && nonEmpty(doc.get("snis")))) return null;
            return protos.contains("https")
                ? Problems.entity("must set one of 'methods', 'hosts', 'headers', 'paths', 'snis' when 'protocols' is 'https'")
                : Problems.entity("must set one of 'methods', 'hosts', 'headers', 'paths' when 'protocols' is 'http'");
        }));

        register(new EntityDef("consumers").key("username").base().with(str("username").unique(), str("custom_id").unique(), tags())
            .check(doc -> doc.get("username") == null && doc.get("custom_id") == null
                ? Problems.entity("at least one of these fields must be non-empty: 'custom_id', 'username'") : null));

        register(new EntityDef("upstreams").key("name").base().with(
            str("name").req().unique(),
            str("algorithm").def("round-robin").oneOf("consistent-hashing", "least-connections", "round-robin", "latency"),
            str("hash_on").def("none").oneOf(HASH_ON), str("hash_fallback").def("none").oneOf(HASH_ON),
            str("hash_on_header"), str("hash_fallback_header"), str("hash_on_cookie"), str("hash_on_cookie_path").def("/"),
            str("hash_on_query_arg"), str("hash_fallback_query_arg"), str("hash_on_uri_capture"), str("hash_fallback_uri_capture"),
            integer("slots").def(10000).between(10, 65536), healthchecks(), tags(), str("host_header"),
            foreign("client_certificate", "certificates"), bool("use_srv_name", false)
        ).check(doc -> {
            Map<String, Object> errs = new LinkedHashMap<>();
            for (String[] p : new String[][] {{"hash_on", "hash_on_"}, {"hash_fallback", "hash_fallback_"}}) {
                String kind = U.strOr(doc.get(p[0]), "none");
                if (kind.equals("header") || kind.equals("query_arg") || kind.equals("uri_capture")) {
                    if (doc.get(p[1] + kind) == null) errs.put(p[1] + kind, "required field missing");
                } else if (kind.equals("cookie") && doc.get("hash_on_cookie") == null) {
                    errs.put("hash_on_cookie", "required field missing");
                }
            }
            return errs.isEmpty() ? null : new Problems(errs, null);
        }));

        EntityDef targets = new EntityDef("targets").key("target").unique("upstream", "target").with(
            str("id").auto("uuid"), num("created_at").auto("created_at"), num("updated_at").auto("updated_at"),
            foreign("upstream", "upstreams").req().cascade(), str("target").req(), integer("weight").def(100).between(0, 65535), tags()
        ).transform(in -> {
            if (in.get("target") instanceof String t && !t.isEmpty() && !t.contains("]") && !t.contains(":")) in.put("target", t + ":8000");
        }).check(doc -> {
            String t = U.strOr(doc.get("target"), "");
            int i = t.lastIndexOf(':');
            String bad = "Invalid target ('" + t + "'); not a valid hostname or ip address";
            if (i <= 0) return Problems.field("target", bad);
            try {
                int p = Integer.parseInt(t.substring(i + 1));
                return p < 0 || p > 65535 ? Problems.field("target", bad) : null;
            } catch (NumberFormatException e) {
                return Problems.field("target", bad);
            }
        });
        targets.msTime = true;
        register(targets);

        register(new EntityDef("plugins").key("instance_name").base().with(
            str("name").req(), str("instance_name").unique(),
            foreign("route", "routes").cascade(), foreign("service", "services").cascade(), foreign("consumer", "consumers").cascade(),
            any("config"),
            new Field("protocols", SET).of(new Field(null, STRING).oneOf(PROTOCOLS)).req().def(List.of("grpc", "grpcs", "http", "https")),
            bool("enabled", true).req(), tags()));

        register(new EntityDef("vaults").key("prefix").base().with(str("prefix").req().unique(), str("name").req(), str("description"), any("config"), tags()));
        register(new EntityDef("key_sets").path("key-sets").key("name").base().with(str("name").unique(), tags()));
        register(new EntityDef("keys").key("name").base().with(
            foreign("set", "key_sets").cascade(), str("name").unique(), str("kid").req(), str("jwk").secret(),
            record("pem", str("private_key").secret(), str("public_key")), tags()
        ).check(doc -> doc.get("jwk") == null && doc.get("pem") == null
            ? Problems.entity("at least one of these fields must be non-empty: 'jwk', 'pem'") : null));

        cred("keyauth_credentials", "key-auths", "key-auth", "key", str("key").unique().secret(), integer("ttl").between(0, 100000000));
        cred("basicauth_credentials", "basic-auths", "basic-auth", "username", str("username").req().unique(), str("password").req().secret());
        cred("jwt_secrets", "jwts", "jwt", "key", str("key").unique(), str("secret").secret(), str("rsa_public_key"),
            str("algorithm").def("HS256").oneOf("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"));
        cred("acls", "acls", "acls", null, str("group").req());
        get("acls").unique("consumer", "group");
        get("jwt_secrets").check(doc -> !U.strOr(doc.get("algorithm"), "HS256").startsWith("HS") && doc.get("rsa_public_key") == null
            ? Problems.field("rsa_public_key", "required field missing") : null);

        register(new EntityDef("rbac_users").path("rbac/users").key("name").base().with(
            str("name").req().unique(), str("user_token").req().unique().secret(), str("user_token_ident"), str("comment"),
            bool("enabled", true).req(),
            new Field("roles", SET).of(new Field(null, STRING).oneOf("super-admin", "read-only")).req().def(List.of("super-admin"))));
    }
}
