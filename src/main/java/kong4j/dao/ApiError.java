package kong4j.dao;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import kong4j.schema.Schema;
import kong4j.util.Json;
import kong4j.util.U;

/** An Admin API error in Kong's wire format. */
public final class ApiError extends RuntimeException {
    public final int status;
    public String name;
    public Object fields;
    public int code;

    public ApiError(int status, String message, String name, Object fields, int code) {
        super(message, null, false, false);
        this.status = status;
        this.name = name;
        this.fields = fields;
        this.code = code;
    }

    public Map<String, Object> body() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("message", getMessage());
        if (name != null) m.put("name", name);
        if (fields != null) m.put("fields", fields);
        if (code != 0) m.put("code", code);
        return m;
    }

    public static ApiError notFound() { return new ApiError(404, "Not found", null, null, 0); }

    public static ApiError message(int status, String msg) { return new ApiError(status, msg, null, null, 0); }

    public static ApiError schema(Map<String, Object> errs) {
        List<String> parts = Schema.flatten(errs);
        String joined = String.join("; ", parts);
        String msg = parts.size() > 1 ? parts.size() + " schema violations (" + joined + ")" : "schema violation (" + joined + ")";
        return new ApiError(400, msg, "schema violation", errs, 2);
    }

    public static ApiError field(String field, Object msg) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(field, msg);
        return schema(m);
    }

    /** Formats a value the way Kong's Lua code prints tables in messages. */
    static String lua(Object v) {
        if (v == null) return "null";
        if (v instanceof String s) return "\"" + s + "\"";
        if (v instanceof Map<?, ?> m) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, Object> e : new TreeMap<>(U.map(m)).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                sb.append(e.getKey()).append('=').append(lua(e.getValue()));
            }
            return sb.append('}').toString();
        }
        return Json.write(v);
    }

    public static ApiError unique(Map<String, Object> fields) {
        return new ApiError(409, "UNIQUE violation detected on '" + lua(fields) + "'", "unique constraint violation", fields, 5);
    }

    public static ApiError primaryKey(String id) {
        Map<String, Object> f = U.obj("id", id);
        return new ApiError(409, "primary key violation on key '" + lua(f) + "'", "primary key violation", f, 3);
    }

    public static ApiError foreignKey(String field, Map<String, Object> ref, String kind) {
        Map<String, Object> f = new LinkedHashMap<>();
        f.put(field, ref);
        return new ApiError(400, "the foreign key '" + lua(ref) + "' does not reference an existing '" + kind + "' entity.", "foreign key violation", f, 4);
    }

    public static ApiError referencedBy(String kind, String by) {
        return new ApiError(400, "an existing '" + by + "' entity references this '" + kind + "' entity", "foreign key violation",
            U.obj("@referenced_by", by), 4);
    }

    public static ApiError invalidSize() {
        return new ApiError(400, "size must be an integer between 1 and 1000", "invalid size", null, 9);
    }

    public static ApiError invalidOffset(String off) {
        return new ApiError(400, "'" + off + "' is not a valid offset: bad base64 encoding", "invalid offset", null, 7);
    }
}
