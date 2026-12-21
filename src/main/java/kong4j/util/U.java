package kong4j.util;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Small helpers for working with JSON-like values (Map / List / String / Double / Boolean). */
public final class U {
    private U() {}

    public static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern UUID = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final String ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    public static String str(Object o) { return o instanceof String s ? s : null; }
    public static String strOr(Object o, String def) { return o instanceof String s ? s : def; }
    public static Double num(Object o) { return o instanceof Number n ? Double.valueOf(n.doubleValue()) : null; }
    public static int intOr(Object o, int def) { return o instanceof Number n ? (int) n.doubleValue() : def; }
    public static double dblOr(Object o, double def) { return o instanceof Number n ? n.doubleValue() : def; }
    public static boolean bool(Object o) { return o instanceof Boolean b && b; }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> map(Object o) { return o instanceof Map<?, ?> m ? (Map<String, Object>) m : null; }

    @SuppressWarnings("unchecked")
    public static List<Object> list(Object o) { return o instanceof List<?> l ? (List<Object>) l : null; }

    /** The string elements of a list value; never null. */
    public static List<String> strings(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?> l) for (Object x : l) if (x instanceof String s) out.add(s);
        return out;
    }

    /** Navigates nested maps: rec(cfg, "healthchecks", "active"). Never null. */
    public static Map<String, Object> rec(Map<String, Object> m, String... path) {
        Map<String, Object> cur = m;
        for (String p : path) {
            cur = cur == null ? null : map(cur.get(p));
        }
        return cur == null ? Map.of() : cur;
    }

    public static String id(Map<String, Object> e) { return e == null ? null : str(e.get("id")); }

    /** The id inside a foreign reference value ({"id": "..."}), or "". */
    public static String refId(Object v) {
        Map<String, Object> m = map(v);
        String s = m == null ? null : str(m.get("id"));
        return s == null ? "" : s;
    }

    public static boolean isUuid(String s) { return s != null && s.length() == 36 && UUID.matcher(s).matches(); }

    public static String uuid() { return java.util.UUID.randomUUID().toString(); }

    public static String randomString(int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) sb.append(ALNUM.charAt(RANDOM.nextInt(ALNUM.length())));
        return sb.toString();
    }

    public static String hex(byte[] b) {
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[2 * i] = HEX[(b[i] >> 4) & 0xf];
            out[2 * i + 1] = HEX[b[i] & 0xf];
        }
        return new String(out);
    }

    public static Object deepCopy(Object v) {
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put((String) k, deepCopy(x)));
            return out;
        }
        if (v instanceof List<?> l) {
            List<Object> out = new ArrayList<>(l.size());
            for (Object x : l) out.add(deepCopy(x));
            return out;
        }
        if (v instanceof Number n && !(v instanceof Double)) return n.doubleValue();
        return v;
    }

    /** Builds a map from alternating keys and values; values are deep-copied into the JSON model. */
    public static Map<String, Object> obj(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], deepCopy(kv[i + 1]));
        return m;
    }

    public static List<Object> arr(Object... items) {
        List<Object> l = new ArrayList<>(items.length);
        for (Object x : items) l.add(deepCopy(x));
        return l;
    }

    public static boolean constantTimeEquals(String a, String b) {
        return java.security.MessageDigest.isEqual(a.getBytes(java.nio.charset.StandardCharsets.UTF_8), b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public static byte[] sha256(byte[] in) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(in);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256Hex(String s) { return hex(sha256(s.getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
}
