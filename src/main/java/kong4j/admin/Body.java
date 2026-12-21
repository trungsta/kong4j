package kong4j.admin;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import kong4j.dao.ApiError;
import kong4j.util.Json;
import kong4j.util.U;

/** Request body parsing: JSON, YAML, form-encoded and multipart, in Kong's notations. */
public final class Body {
    private Body() {}

    /** A parsed body; lenient is true for form encodings, whose values are all strings and need schema-driven coercion. */
    public record Parsed(Map<String, Object> map, boolean lenient) {}

    private static final String ARRAY = "\u0000array";

    /** Stores a form value under Kong's key notation: "config.minute", "hosts[]", "hosts[1]", "headers.x-test[]". */
    @SuppressWarnings("unchecked")
    private static void setPath(Map<String, Object> root, String key, String value) {
        List<String> tokens = new ArrayList<>();
        for (String part : key.split("\\.")) {
            while (true) {
                int i = part.indexOf('[');
                if (i < 0 || !part.endsWith("]")) {
                    tokens.add(part);
                    break;
                }
                int j = part.indexOf(']', i);
                if (i > 0) tokens.add(part.substring(0, i));
                tokens.add("[" + part.substring(i + 1, j) + "]");
                part = part.substring(j + 1);
                if (part.isEmpty()) break;
            }
        }
        Map<String, Object> cur = root;
        for (int t = 0; t < tokens.size(); t++) {
            String tok = tokens.get(t), name = tok;
            boolean index = tok.startsWith("[");
            if (index) {
                String idx = tok.substring(1, tok.length() - 1);
                cur.put(ARRAY, true);
                if (idx.isEmpty()) idx = Integer.toString(cur.size()); // the marker counts as one, so this is count + 1
                name = idx;
            }
            if (t == tokens.size() - 1) {
                Object prev = cur.get(name);
                if (prev != null && !index) { // a repeated plain key becomes an array
                    if (prev instanceof Map<?, ?> pm && Boolean.TRUE.equals(pm.get(ARRAY))) {
                        ((Map<String, Object>) pm).put(Integer.toString(pm.size()), value);
                        return;
                    }
                    if (prev instanceof String ps) {
                        Map<String, Object> arr = new LinkedHashMap<>();
                        arr.put(ARRAY, true);
                        arr.put("1", ps);
                        arr.put("2", value);
                        cur.put(name, arr);
                        return;
                    }
                }
                cur.put(name, value);
                return;
            }
            Object next = cur.get(name);
            if (!(next instanceof Map<?, ?>)) {
                next = new LinkedHashMap<String, Object>();
                cur.put(name, next);
            }
            cur = (Map<String, Object>) next;
        }
    }

    private static Object finish(Object v) {
        Map<String, Object> m = U.map(v);
        if (m == null) return v;
        if (Boolean.TRUE.equals(m.get(ARRAY))) {
            m.remove(ARRAY);
            TreeMap<Integer, Object> sorted = new TreeMap<>();
            int extra = 1_000_000;
            for (Map.Entry<String, Object> e : m.entrySet()) {
                int k;
                try {
                    k = Integer.parseInt(e.getKey());
                } catch (NumberFormatException x) {
                    k = extra++;
                }
                sorted.put(k, finish(e.getValue()));
            }
            return new ArrayList<>(sorted.values());
        }
        m.replaceAll((k, x) -> finish(x));
        return m;
    }

    static Map<String, Object> form(List<String[]> pairs) {
        Map<String, Object> root = new LinkedHashMap<>();
        pairs.stream().sorted((a, b) -> a[0].compareTo(b[0])).forEach(p -> setPath(root, p[0], p[1]));
        return U.map(finish(root));
    }

    static List<String[]> urlencoded(String body) {
        List<String[]> out = new ArrayList<>();
        for (String pair : body.split("&")) {
            if (pair.isEmpty()) continue;
            int i = pair.indexOf('=');
            try {
                out.add(new String[] {URLDecoder.decode(i < 0 ? pair : pair.substring(0, i), StandardCharsets.UTF_8),
                    i < 0 ? "" : URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8)});
            } catch (IllegalArgumentException e) {
                throw ApiError.message(400, "Cannot parse request body");
            }
        }
        return out;
    }

    private static List<String[]> multipart(byte[] raw, String contentType) {
        int bi = contentType.indexOf("boundary=");
        if (bi < 0) throw ApiError.message(400, "Cannot parse request body");
        String boundary = contentType.substring(bi + 9).split(";")[0].trim().replace("\"", "");
        String body = new String(raw, StandardCharsets.ISO_8859_1);
        List<String[]> out = new ArrayList<>();
        for (String part : body.split("--" + java.util.regex.Pattern.quote(boundary))) {
            int sep = part.indexOf("\r\n\r\n");
            if (sep < 0) continue;
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("name=\"([^\"]*)\"").matcher(part.substring(0, sep));
            if (!m.find()) continue;
            String value = part.substring(sep + 4);
            if (value.endsWith("\r\n")) value = value.substring(0, value.length() - 2);
            out.add(new String[] {m.group(1), new String(value.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8)});
        }
        return out;
    }

    /** Converts YAML-decoded values into the JSON value model. */
    private static Object normalize(Object v) {
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put(String.valueOf(k), normalize(x)));
            return out;
        }
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            for (Object x : l) out.add(normalize(x));
            return out;
        }
        if (v instanceof Number n) return n.doubleValue();
        if (v == null || v instanceof String || v instanceof Boolean) return v;
        return v.toString();
    }

    /** Decodes a declarative configuration (YAML, of which JSON is a subset). */
    public static Map<String, Object> parseConfig(String raw) {
        LoaderOptions lo = new LoaderOptions();
        lo.setMaxAliasesForCollections(50);
        lo.setCodePointLimit(64 << 20);
        Object doc = new Yaml(new SafeConstructor(lo)).load(raw);
        if (doc == null) return new LinkedHashMap<>();
        if (!(doc instanceof Map<?, ?>)) throw new IllegalArgumentException("expected a mapping at the top level");
        return U.map(normalize(doc));
    }

    private static Object plain(Object v) {
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put(String.valueOf(k), plain(x)));
            return out;
        }
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            for (Object x : l) out.add(plain(x));
            return out;
        }
        if (v instanceof Double d && d == Math.rint(d) && Math.abs(d) < 1e15) return (long) (double) d;
        if (v instanceof Double d && Double.isFinite(d)) return java.math.BigDecimal.valueOf(d);
        return v;
    }

    public static String toYaml(Map<String, Object> doc) {
        DumperOptions o = new DumperOptions();
        o.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        o.setWidth(200);
        return new Yaml(o).dump(plain(doc));
    }

    public static Parsed parse(byte[] raw, String contentTypeHeader) {
        String header = contentTypeHeader == null ? "" : contentTypeHeader;
        String ct = header.split(";")[0].trim().toLowerCase();
        String text = new String(raw, StandardCharsets.UTF_8);
        switch (ct) {
            case "application/x-www-form-urlencoded":
                return new Parsed(form(urlencoded(text)), true);
            case "multipart/form-data":
                return new Parsed(form(multipart(raw, header)), true);
            case "text/yaml", "application/yaml", "application/x-yaml":
                try {
                    return new Parsed(parseConfig(text), false);
                } catch (RuntimeException e) {
                    throw ApiError.message(400, "Cannot parse YAML body");
                }
            default:
        }
        if (text.isBlank()) return new Parsed(new LinkedHashMap<>(), false);
        try {
            return new Parsed(Json.parseObject(text), false);
        } catch (Json.ParseException e) {
            throw ApiError.message(400, "Cannot parse JSON body");
        }
    }
}
