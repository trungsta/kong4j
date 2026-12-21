package kong4j.admin;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import kong4j.dao.ApiError;
import kong4j.dao.Dao;
import kong4j.schema.Entities;
import kong4j.schema.EntityDef;
import kong4j.schema.Field;
import kong4j.store.Reader;
import kong4j.util.U;

/** Imports and exports the whole configuration in Kong's declarative format (the kong.yml used by DB-less mode and decK). */
public final class Declarative {
    private Declarative() {}

    private static String foreignField(EntityDef ent, String parentKind) {
        for (Field f : ent.fields) if (Field.FOREIGN.equals(f.type) && parentKind.equals(f.reference)) return f.name;
        return null;
    }

    /** Deletes every entity. */
    public static void wipe(Dao.Txn t) {
        for (String kind : Entities.order()) for (Map<String, Object> e : t.list(kind)) t.tx.delete(kind, U.id(e));
    }

    /** Inserts every entity of a declarative document. */
    public static void load(Dao.Txn t, Map<String, Object> doc) {
        boolean saved = t.noTransform;
        if (Boolean.FALSE.equals(doc.get("_transform"))) t.noTransform = true;
        try {
            List<Map<String, Object>> deferredPlugins = new ArrayList<>();
            for (String kind : Entities.order()) {
                if (kind.equals("plugins")) continue;
                List<Object> list = U.list(doc.get(kind));
                if (list != null) for (Object raw : list) insert(t, kind, raw, null, deferredPlugins);
            }
            List<Object> plugins = U.list(doc.get("plugins"));
            if (plugins != null) for (Object raw : plugins) insert(t, "plugins", raw, new LinkedHashMap<>(), deferredPlugins);
            // Plugins may point at entities declared later in the file, so they go last.
            for (Map<String, Object> p : deferredPlugins) t.insert("plugins", p, false);
        } finally {
            t.noTransform = saved;
        }
    }

    private static void insert(Dao.Txn t, String kind, Object raw, Map<String, Object> inject, List<Map<String, Object>> deferredPlugins) {
        EntityDef ent = Entities.get(kind);
        Map<String, Object> src = U.map(raw);
        if (src == null) throw ApiError.field(kind, "expected a record");
        Map<String, Object> item = new LinkedHashMap<>();
        Map<String, List<Object>> children = new LinkedHashMap<>();
        for (Map.Entry<String, Object> en : src.entrySet()) {
            EntityDef child = Entities.get(en.getKey());
            List<Object> list = U.list(en.getValue());
            if (child != null && ent.field(en.getKey()) == null && foreignField(child, kind) != null && list != null) {
                boolean plainSnis = en.getKey().equals("snis") && !list.isEmpty() && list.get(0) instanceof String;
                if (!plainSnis) {
                    children.put(en.getKey(), list);
                    continue;
                }
            }
            item.put(en.getKey(), en.getValue());
        }
        if (inject != null) item.putAll(inject);
        for (Field f : ent.fields) {
            if (Field.FOREIGN.equals(f.type) && item.get(f.name) instanceof String ref) {
                String key = Entities.get(f.reference).endpointKey;
                if (U.isUuid(ref)) item.put(f.name, U.obj("id", ref));
                else if (key != null) item.put(f.name, U.obj(key, ref));
            }
        }
        if (kind.equals("plugins")) {
            deferredPlugins.add(item);
            return;
        }
        Map<String, Object> stored = t.insert(kind, item, false);
        children.forEach((childKind, list) -> {
            String field = foreignField(Entities.get(childKind), kind);
            for (Object c : list) insert(t, childKind, c, U.obj(field, U.obj("id", stored.get("id"))), deferredPlugins);
        });
    }

    /** Renders the whole configuration as a flat declarative document. */
    public static Map<String, Object> export(Reader r) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("_format_version", "3.0");
        doc.put("_transform", false);
        for (String kind : Entities.order()) {
            EntityDef ent = Entities.get(kind);
            List<Object> out = new ArrayList<>();
            for (Map<String, Object> e : r.list(kind)) {
                Map<String, Object> item = new LinkedHashMap<>();
                e.forEach((k, v) -> {
                    if (v == null) return;
                    Field f = ent.field(k);
                    item.put(k, f != null && Field.FOREIGN.equals(f.type) ? U.refId(v) : v);
                });
                out.add(item);
            }
            if (!out.isEmpty()) doc.put(kind, out);
        }
        return doc;
    }
}
