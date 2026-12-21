package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Plugin;
import kong4j.schema.Field;
import kong4j.util.Hdr;
import kong4j.util.Json;
import kong4j.util.U;

final class TransformPlugins {
    private TransformPlugins() {}

    record Kv(String k, String v) {}

    static List<Kv> pairs(List<String> l) {
        List<Kv> out = new ArrayList<>();
        for (String s : l) {
            int i = s.indexOf(':');
            out.add(i < 0 ? new Kv(s.trim(), "") : new Kv(s.substring(0, i).trim(), s.substring(i + 1).trim()));
        }
        return out;
    }

    /** remove / rename / replace / add / append, in Kong's order. */
    record Ops(List<String> remove, List<Kv> rename, List<Kv> replace, List<Kv> add, List<Kv> append) {
        static Ops from(Cfg cfg, String key) {
            return new Ops(cfg.rec("remove").strings(key), pairs(cfg.rec("rename").strings(key)), pairs(cfg.rec("replace").strings(key)),
                pairs(cfg.rec("add").strings(key)), pairs(cfg.rec("append").strings(key)));
        }

        boolean empty() { return remove.isEmpty() && rename.isEmpty() && replace.isEmpty() && add.isEmpty() && append.isEmpty(); }

        void headers(Hdr h) {
            for (String n : remove) h.del(n);
            for (Kv p : rename) {
                List<String> vs = h.del(p.k);
                if (vs != null) h.setAll(p.v, vs);
            }
            for (Kv p : replace) if (h.has(p.k)) h.set(p.k, p.v);
            for (Kv p : add) if (!h.has(p.k)) h.set(p.k, p.v);
            for (Kv p : append) h.add(p.k, p.v);
        }

        void query(Map<String, List<String>> q) {
            for (String n : remove) q.remove(n);
            for (Kv p : rename) {
                List<String> vs = q.remove(p.k);
                if (vs != null) q.put(p.v, vs);
            }
            for (Kv p : replace) if (q.containsKey(p.k)) q.put(p.k, new ArrayList<>(List.of(p.v)));
            for (Kv p : add) if (!q.containsKey(p.k)) q.put(p.k, new ArrayList<>(List.of(p.v)));
            for (Kv p : append) q.computeIfAbsent(p.k, x -> new ArrayList<>()).add(p.v);
        }
    }

    record RequestTransformer(String method, String uri, Ops headers, Ops query) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            if (!method.isEmpty()) c.method = method;
            if (!uri.isEmpty()) c.upstreamPath = uri;
            headers.headers(c.headers);
            if (!query.empty()) {
                query.query(c.query());
                c.saveQuery();
            }
        }
    }

    record ResponseTransformer(Ops headers, Ops json, Map<String, String> types) implements Plugin.HeaderFilter, Plugin.BodyFilter {
        private Object typed(String v, String t) {
            if ("number".equals(t)) {
                try {
                    return Double.valueOf(v);
                } catch (NumberFormatException e) {
                    return v;
                }
            }
            if ("boolean".equals(t)) return v.equals("true");
            return v;
        }

        @Override
        public void headerFilter(Ctx c, Hdr h, int status) { headers.headers(h); }

        @Override
        public void bodyFilter(Ctx c, Plugin.Upstream resp) throws Exception {
            if (json.empty() || !resp.headers.val("Content-Type").contains("application/json") || resp.headers.has("Content-Encoding")) return;
            byte[] raw = resp.body.readNBytes((8 << 20) + 1);
            if (raw.length <= (8 << 20)) {
                try {
                    Map<String, Object> doc = Json.parseObject(new String(raw, StandardCharsets.UTF_8));
                    for (String n : json.remove) doc.remove(n);
                    for (Kv p : json.rename) if (doc.containsKey(p.k)) doc.put(p.v, doc.remove(p.k));
                    for (Kv p : json.replace) if (doc.containsKey(p.k)) doc.put(p.k, typed(p.v, types.get("replace:" + p.k)));
                    for (Kv p : json.add) if (!doc.containsKey(p.k)) doc.put(p.k, typed(p.v, types.get("add:" + p.k)));
                    for (Kv p : json.append) {
                        Object v = typed(p.v, types.get("append:" + p.k)), cur = doc.get(p.k);
                        List<Object> list = cur instanceof List<?> ? new ArrayList<>(U.list(cur)) : cur == null ? new ArrayList<>() : new ArrayList<>(List.of(cur));
                        list.add(v);
                        doc.put(p.k, list);
                    }
                    raw = Json.write(doc).getBytes(StandardCharsets.UTF_8);
                    resp.headers.del("ETag");
                } catch (Json.ParseException notJson) {
                    // leave the body untouched
                }
                resp.body = new ByteArrayInputStream(raw);
                resp.length = raw.length;
            } else {
                resp.body = new java.io.SequenceInputStream(new ByteArrayInputStream(raw), resp.body);
            }
        }
    }

    static final class CorrelationId implements Plugin.Accesser, Plugin.HeaderFilter {
        final String header, generator, prefix = U.uuid();
        final boolean echo;
        final AtomicLong counter = new AtomicLong();

        CorrelationId(String header, String generator, boolean echo) {
            this.header = header;
            this.generator = generator;
            this.echo = echo;
        }

        @Override
        public void access(Ctx c) {
            String id = c.headers.get(header);
            if (id == null || id.isEmpty()) {
                id = switch (generator) {
                    case "uuid" -> U.uuid();
                    case "tracker" -> c.clientIp + "-" + c.startMillis + "-" + c.requestId;
                    default -> prefix + "#" + counter.incrementAndGet();
                };
                c.headers.set(header, id);
            }
            c.set("correlation-id", id);
        }

        @Override
        public void headerFilter(Ctx c, Hdr h, int status) {
            if (echo && c.get("correlation-id") instanceof String id) h.set(header, id);
        }
    }

    private static Field kv(String name) {
        return new Field(name, ARRAY).of(new Field(null, STRING)).def(List.of()).check(v -> {
            for (Object x : (List<?>) v) if (x instanceof String s && !s.contains(":")) return "invalid value: " + s + " (expected name:value)";
            return null;
        });
    }

    private static Field names(String name) { return new Field(name, ARRAY).of(new Field(null, STRING)).def(List.of()); }

    static void register() {
        Plugin.register(new Plugin.Def("request-transformer", 801).fields(
            str("http_method").oneOf("GET", "HEAD", "PUT", "PATCH", "POST", "DELETE", "OPTIONS", "TRACE", "CONNECT"),
            Field.record("remove", names("headers"), names("querystring")).req(),
            Field.record("rename", kv("headers"), kv("querystring")).req(),
            Field.record("replace", kv("headers"), kv("querystring"), str("uri")).req(),
            Field.record("add", kv("headers"), kv("querystring")).req(),
            Field.record("append", kv("headers"), kv("querystring")).req()
        ).factory((e, cfg) -> new RequestTransformer(cfg.str("http_method"), cfg.rec("replace").str("uri"), Ops.from(cfg, "headers"), Ops.from(cfg, "querystring"))));

        Field jsonTypes = new Field("json_types", ARRAY).of(new Field(null, STRING).oneOf("boolean", "number", "string")).def(List.of());
        Plugin.register(new Plugin.Def("response-transformer", 800).fields(
            Field.record("remove", names("json"), names("headers")).req(),
            Field.record("rename", kv("json"), kv("headers")).req(),
            Field.record("replace", kv("json"), jsonTypes, kv("headers")).req(),
            Field.record("add", kv("json"), jsonTypes, kv("headers")).req(),
            Field.record("append", kv("json"), jsonTypes, kv("headers")).req()
        ).factory((e, cfg) -> {
            Map<String, String> types = new HashMap<>();
            for (String op : List.of("replace", "add", "append")) {
                List<Kv> keys = pairs(cfg.rec(op).strings("json"));
                List<String> ts = cfg.rec(op).strings("json_types");
                for (int i = 0; i < ts.size() && i < keys.size(); i++) types.put(op + ":" + keys.get(i).k, ts.get(i));
            }
            return new ResponseTransformer(Ops.from(cfg, "headers"), Ops.from(cfg, "json"), types);
        }));

        Plugin.register(new Plugin.Def("correlation-id", 100001).fields(str("header_name").def("Kong-Request-ID"),
            str("generator").def("uuid#counter").oneOf("uuid", "uuid#counter", "tracker"), bool("echo_downstream", false))
            .factory((e, cfg) -> new CorrelationId(cfg.str("header_name"), cfg.str("generator"), cfg.bool("echo_downstream"))));
    }
}
