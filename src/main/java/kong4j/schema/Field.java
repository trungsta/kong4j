package kong4j.schema;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import kong4j.util.U;

/** One attribute of an entity or of a plugin's config. */
public final class Field {
    public static final String STRING = "string", NUMBER = "number", INTEGER = "integer", BOOLEAN = "boolean", ARRAY = "array",
        SET = "set", MAP = "map", RECORD = "record", FOREIGN = "foreign", ANY = "json";

    public String name, type;
    public boolean required, unique, uuid, sensitive;
    public Object def;
    public List<String> oneOf;
    public double[] between;
    public Integer lenMin;
    public Field elements, values;
    public List<Field> fields;
    public String reference, onDelete, auto, help;
    public Function<Object, String> validate;

    public Field(String name, String type) {
        this.name = name;
        this.type = type;
    }

    public static Field str(String name) { return new Field(name, STRING); }
    public static Field num(String name) { return new Field(name, NUMBER); }
    public static Field integer(String name) { return new Field(name, INTEGER); }
    public static Field bool(String name, boolean def) { return new Field(name, BOOLEAN).def(def); }
    public static Field bool(String name) { return new Field(name, BOOLEAN); }
    public static Field any(String name) { return new Field(name, ANY); }
    public static Field strArr(String name, String... def) {
        Field f = new Field(name, ARRAY).of(new Field(null, STRING));
        return def.length > 0 ? f.def(List.of(def)) : f;
    }
    public static Field strSet(String name, String... def) {
        Field f = new Field(name, SET).of(new Field(null, STRING));
        return def.length > 0 ? f.def(List.of(def)) : f;
    }
    public static Field record(String name, Field... fields) {
        Field f = new Field(name, RECORD);
        f.fields = List.of(fields);
        return f;
    }
    public static Field foreign(String name, String reference) {
        Field f = new Field(name, FOREIGN);
        f.reference = reference;
        return f;
    }
    public static Field map(String name, Field values) {
        Field f = new Field(name, MAP);
        f.values = values;
        return f;
    }

    public Field req() { required = true; return this; }
    public Field def(Object v) { def = U.deepCopy(v); return this; }
    public Field unique() { unique = true; return this; }
    public Field uuid() { uuid = true; return this; }
    public Field secret() { sensitive = true; return this; }
    public Field oneOf(String... v) { oneOf = List.of(v); return this; }
    public Field between(double a, double b) { between = new double[] {a, b}; return this; }
    public Field lenMin(int n) { lenMin = n; return this; }
    public Field of(Field el) { elements = el; return this; }
    public Field cascade() { onDelete = "cascade"; return this; }
    public Field auto(String a) { auto = a; return this; }
    public Field help(String h) { help = h; return this; }
    public Field check(Function<Object, String> v) { validate = v; return this; }

    /** Renders fields in the format of Kong's /schemas endpoints. */
    public static List<Object> describe(List<Field> fields) {
        List<Object> out = new ArrayList<>();
        for (Field f : fields) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put(f.name, f.describe());
            out.add(one);
        }
        return out;
    }

    Map<String, Object> describe() {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("type", type);
        if (required) d.put("required", true);
        if (def != null) d.put("default", U.deepCopy(def));
        if (unique) d.put("unique", true);
        if (oneOf != null) d.put("one_of", new ArrayList<Object>(oneOf));
        if (between != null) d.put("between", List.of(between[0], between[1]));
        if (lenMin != null) d.put("len_min", lenMin);
        if (uuid) d.put("uuid", true);
        if (sensitive) {
            d.put("referenceable", true);
            d.put("encrypted", true);
        }
        if (help != null) d.put("description", help);
        if ("uuid".equals(auto)) {
            d.put("auto", true);
            d.put("uuid", true);
        } else if (auto != null) {
            d.put("auto", true);
            d.put("timestamp", true);
        }
        if (elements != null) d.put("elements", elements.describe());
        if (values != null) {
            d.put("keys", Map.of("type", "string"));
            d.put("values", values.describe());
        }
        if (RECORD.equals(type)) d.put("fields", describe(fields));
        if (FOREIGN.equals(type)) {
            d.put("reference", reference);
            if (onDelete != null) d.put("on_delete", onDelete);
        }
        return d;
    }
}
