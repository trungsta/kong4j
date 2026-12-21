package kong4j.schema;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import kong4j.util.Json;
import kong4j.util.U;

/** Validates input against field definitions, with Kong's error wording. */
public final class Schema {
    private Schema() {}

    /**
     * Validates in, fills defaults and returns the normalised object. Problems
     * are added to errs (a Kong-style error tree). lenient enables string
     * coercion for form-encoded input.
     */
    public static Map<String, Object> process(List<Field> fields, Map<String, Object> in, boolean lenient, Map<String, Object> errs) {
        Map<String, Object> out = new LinkedHashMap<>();
        Set<String> known = new HashSet<>();
        for (Field f : fields) {
            known.add(f.name);
            Object v = in.get(f.name);
            if (v == null) {
                if (f.def != null) {
                    v = U.deepCopy(f.def);
                } else if (Field.RECORD.equals(f.type) && f.required) {
                    v = new LinkedHashMap<String, Object>();
                } else {
                    if (f.required && f.auto == null) errs.put(f.name, "required field missing");
                    out.put(f.name, null);
                    continue;
                }
            }
            Object[] err = new Object[1];
            Object nv = coerce(f, v, lenient, err);
            if (err[0] != null) errs.put(f.name, err[0]);
            else out.put(f.name, nv);
        }
        for (String k : in.keySet()) if (!known.contains(k)) errs.put(k, "unknown field");
        return out;
    }

    private static Double toNumber(Object v, boolean lenient) {
        if (v instanceof Number n) return n.doubleValue();
        if (lenient && v instanceof String s) {
            try {
                return Double.valueOf(s.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static Object coerce(Field f, Object v, boolean lenient, Object[] err) {
        switch (f.type) {
            case Field.STRING: {
                if (!(v instanceof String s)) { err[0] = "expected a string"; return null; }
                int min = f.lenMin == null ? 1 : f.lenMin;
                if (s.length() < min) { err[0] = "length must be at least " + min; return null; }
                if (f.uuid && !U.isUuid(s)) { err[0] = "expected a valid UUID"; return null; }
                if (f.oneOf != null && !f.oneOf.contains(s)) { err[0] = "expected one of: " + String.join(", ", f.oneOf); return null; }
                if (f.validate != null) {
                    String msg = f.validate.apply(s);
                    if (msg != null) { err[0] = msg; return null; }
                }
                return s;
            }
            case Field.NUMBER:
            case Field.INTEGER: {
                Double n = toNumber(v, lenient);
                boolean isInt = Field.INTEGER.equals(f.type);
                if (n == null || (isInt && n != Math.rint(n))) { err[0] = isInt ? "expected an integer" : "expected a number"; return null; }
                if (f.between != null && (n < f.between[0] || n > f.between[1])) {
                    err[0] = "value should be between " + Json.number(f.between[0]) + " and " + Json.number(f.between[1]);
                    return null;
                }
                if (f.validate != null) {
                    String msg = f.validate.apply(n);
                    if (msg != null) { err[0] = msg; return null; }
                }
                return n;
            }
            case Field.BOOLEAN: {
                if (v instanceof Boolean) return v;
                if (lenient && v instanceof String s) {
                    switch (s.toLowerCase()) {
                        case "true", "1", "on": return Boolean.TRUE;
                        case "false", "0", "off": return Boolean.FALSE;
                        default:
                    }
                }
                err[0] = "expected a boolean";
                return null;
            }
            case Field.ARRAY:
            case Field.SET: {
                List<Object> arr = U.list(v);
                if (arr == null && lenient && v instanceof String s) arr = List.of(s);
                boolean set = Field.SET.equals(f.type);
                if (arr == null) { err[0] = set ? "expected a set" : "expected an array"; return null; }
                List<Object> out = new ArrayList<>(arr.size());
                List<Object> elErrs = null;
                Set<String> seen = new HashSet<>();
                for (int i = 0; i < arr.size(); i++) {
                    Object nx = arr.get(i);
                    if (f.elements != null) {
                        Object[] e = new Object[1];
                        nx = nx == null ? null : coerce(f.elements, nx, lenient, e);
                        if (arr.get(i) == null) e[0] = "required field missing";
                        if (e[0] != null) {
                            if (elErrs == null) elErrs = new ArrayList<>(Collections.nCopies(arr.size(), null));
                            elErrs.set(i, e[0]);
                            continue;
                        }
                    }
                    if (set && !seen.add(String.valueOf(nx))) continue;
                    out.add(nx);
                }
                if (elErrs != null) { err[0] = elErrs; return null; }
                if (f.lenMin != null && out.size() < f.lenMin) { err[0] = "length must be at least " + f.lenMin; return null; }
                if (f.validate != null) {
                    String msg = f.validate.apply(out);
                    if (msg != null) { err[0] = msg; return null; }
                }
                return out;
            }
            case Field.MAP: {
                Map<String, Object> m = U.map(v);
                if (m == null) { err[0] = "expected a map"; return null; }
                Map<String, Object> out = new LinkedHashMap<>();
                Map<String, Object> errs = new LinkedHashMap<>();
                for (Map.Entry<String, Object> en : m.entrySet()) {
                    if (f.values == null) { out.put(en.getKey(), en.getValue()); continue; }
                    Object[] e = new Object[1];
                    Object nx = coerce(f.values, en.getValue(), lenient, e);
                    if (e[0] != null) errs.put(en.getKey(), e[0]);
                    else out.put(en.getKey(), nx);
                }
                if (!errs.isEmpty()) { err[0] = errs; return null; }
                return out;
            }
            case Field.RECORD: {
                Map<String, Object> m = U.map(v);
                if (m == null) { err[0] = "expected a record"; return null; }
                Map<String, Object> errs = new LinkedHashMap<>();
                Map<String, Object> out = process(f.fields, m, lenient, errs);
                if (!errs.isEmpty()) { err[0] = errs; return null; }
                return out;
            }
            case Field.FOREIGN: {
                Map<String, Object> m = U.map(v);
                if (m == null || m.isEmpty()) { err[0] = "expected a record"; return null; }
                return m;
            }
            default:
                return v;
        }
    }

    /** Renders an error tree the way Kong does inside "message". */
    public static List<String> flatten(Map<String, Object> errs) {
        List<String> out = new ArrayList<>();
        walk("", errs, out);
        return out;
    }

    private static void walk(String prefix, Object v, List<String> out) {
        if (v instanceof String s) {
            out.add(prefix.isEmpty() || prefix.startsWith("@entity") ? s : prefix + ": " + s);
        } else if (v instanceof List<?> l) {
            boolean entity = prefix.startsWith("@entity");
            for (int i = 0; i < l.size(); i++) {
                if (l.get(i) == null) continue;
                walk(entity ? prefix : (prefix.isEmpty() ? "" : prefix + ".") + (i + 1), l.get(i), out);
            }
        } else if (v instanceof Map<?, ?> m) {
            for (Map.Entry<String, Object> e : new TreeMap<>(U.map(m)).entrySet()) {
                walk(prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey(), e.getValue(), out);
            }
        }
    }
}
