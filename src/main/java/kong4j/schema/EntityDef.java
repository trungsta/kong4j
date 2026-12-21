package kong4j.schema;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/** Describes one Kong entity type. */
public final class EntityDef {
    /** Result of an entity-level check: per-field errors and whole-entity errors. */
    public record Problems(Map<String, Object> fields, List<String> entity) {
        public static Problems entity(String msg) { return new Problems(null, List.of(msg)); }
        public static Problems field(String field, String msg) { return new Problems(Map.of(field, msg), null); }
    }

    public final String name;      // schema name, also the datastore kind
    public String path;            // Admin API collection path
    public String nestedPath;      // segment used under a parent (consumers/{c}/key-auth)
    public String endpointKey;     // unique field usable instead of the id in URLs
    public List<Field> fields = new ArrayList<>();
    public List<List<String>> uniques = new ArrayList<>();
    public boolean msTime;
    public Consumer<Map<String, Object>> transform;
    public Function<Map<String, Object>, Problems> check;

    public EntityDef(String name) {
        this.name = name;
        this.path = name;
    }

    public Field field(String n) {
        for (Field f : fields) if (f.name.equals(n)) return f;
        return null;
    }

    public EntityDef key(String k) { endpointKey = k; return this; }
    public EntityDef path(String p) { path = p; return this; }
    public EntityDef with(Field... fs) { fields.addAll(List.of(fs)); return this; }
    public EntityDef unique(String... fs) { uniques.add(List.of(fs)); return this; }
    public EntityDef transform(Consumer<Map<String, Object>> t) { transform = t; return this; }
    public EntityDef check(Function<Map<String, Object>, Problems> c) { check = c; return this; }

    /** Adds the id / created_at / updated_at fields every core entity has. */
    public EntityDef base() {
        return with(Field.str("id").auto("uuid"), Field.integer("created_at").auto("created_at"), Field.integer("updated_at").auto("updated_at"));
    }
}
