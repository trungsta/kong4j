package kong4j.store;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** A write transaction: reads see its own pending writes. */
public final class Tx implements Reader {
    private static final Map<String, Object> DELETED = Map.of();
    private final Db db;
    private final Map<String, Map<String, Map<String, Object>>> pending = new HashMap<>();
    final List<Backend.Change> order = new ArrayList<>();

    Tx(Db db) { this.db = db; }

    @Override
    public Map<String, Object> get(String kind, String id) {
        Map<String, Map<String, Object>> m = pending.get(kind);
        if (m != null && m.containsKey(id)) {
            Map<String, Object> e = m.get(id);
            return e == DELETED ? null : e;
        }
        return db.get(kind, id);
    }

    @Override
    public List<Map<String, Object>> list(String kind) {
        List<Map<String, Object>> base = db.list(kind);
        Map<String, Map<String, Object>> m = pending.get(kind);
        if (m == null || m.isEmpty()) return base;
        TreeMap<String, Map<String, Object>> merged = new TreeMap<>();
        for (Map<String, Object> e : base) merged.put((String) e.get("id"), e);
        m.forEach((id, e) -> {
            if (e == DELETED) merged.remove(id);
            else merged.put(id, e);
        });
        return new ArrayList<>(merged.values());
    }

    public void put(String kind, String id, Map<String, Object> e) {
        pending.computeIfAbsent(kind, k -> new HashMap<>()).put(id, e);
        order.add(new Backend.Change(kind, id, e));
    }

    public void delete(String kind, String id) {
        pending.computeIfAbsent(kind, k -> new HashMap<>()).put(id, DELETED);
        order.add(new Backend.Change(kind, id, null));
    }
}
