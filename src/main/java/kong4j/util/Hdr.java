package kong4j.util;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** HTTP headers: case-insensitive names, multiple values per name. */
public final class Hdr {
    private final TreeMap<String, List<String>> map = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

    public Hdr() {}

    public Hdr(Map<String, List<String>> src) { src.forEach((k, v) -> { if (k != null) map.put(k, new ArrayList<>(v)); }); }

    public String get(String name) {
        List<String> v = map.get(name);
        return v == null || v.isEmpty() ? null : v.get(0);
    }

    /** The first value, or "" when absent. */
    public String val(String name) {
        String v = get(name);
        return v == null ? "" : v;
    }

    public List<String> all(String name) {
        List<String> v = map.get(name);
        return v == null ? List.of() : v;
    }

    public boolean has(String name) { return map.containsKey(name); }

    public Hdr set(String name, String value) {
        List<String> l = new ArrayList<>(1);
        l.add(value);
        map.put(name, l);
        return this;
    }

    public Hdr add(String name, String value) {
        map.computeIfAbsent(name, k -> new ArrayList<>(1)).add(value);
        return this;
    }

    public void setAll(String name, List<String> values) { map.put(name, new ArrayList<>(values)); }

    public List<String> del(String name) { return map.remove(name); }

    public Map<String, List<String>> entries() { return map; }

    public void putAll(Hdr other) { other.map.forEach((k, v) -> map.put(k, new ArrayList<>(v))); }

    /** Adds every value of other, keeping what is already here. */
    public void addAll(Hdr other) { other.map.forEach((k, v) -> map.computeIfAbsent(k, x -> new ArrayList<>()).addAll(v)); }

    public boolean isEmpty() { return map.isEmpty(); }

    /**
     * Parses Cookie request headers into name/value pairs. Besides the usual
     * "a=1; b=2" it accepts the older RFC 2965 form some clients still send
     * ($Version="1", a="1";$Path="/").
     */
    public static Map<String, String> cookies(List<String> lines) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        for (String line : lines) {
            for (String part : line.split("[;,]")) {
                String p = part.trim();
                int i = p.indexOf('=');
                if (i <= 0 || p.charAt(0) == '$') continue;
                String v = p.substring(i + 1);
                if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) v = v.substring(1, v.length() - 1);
                out.putIfAbsent(p.substring(0, i), v);
            }
        }
        return out;
    }
}
