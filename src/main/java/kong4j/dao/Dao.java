package kong4j.dao;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

import kong4j.schema.Entities;
import kong4j.schema.EntityDef;
import kong4j.schema.Field;
import kong4j.schema.Schema;
import kong4j.store.Db;
import kong4j.store.Reader;
import kong4j.store.Tx;
import kong4j.util.Pem;
import kong4j.util.U;

/**
 * Kong's entity semantics on top of the store: defaults, validation,
 * uniqueness, foreign keys, cascades and pagination.
 */
public final class Dao {
    /** What the DAO needs to know about an installed plugin. */
    public record PluginInfo(List<Field> fields, Function<Map<String, Object>, Map<String, Object>> validate, boolean noConsumer) {}

    public record Page(List<Map<String, Object>> data, String next) {}

    public final Db db;
    public Function<String, PluginInfo> plugins = n -> null;

    public Dao(Db db) { this.db = db; }

    /** Runs work in one atomic, cluster-serialised write transaction. */
    public void tx(Consumer<Txn> work) {
        try {
            db.update(tx -> work.accept(new Txn(tx)));
        } catch (ApiError e) {
            throw e;
        } catch (Exception e) {
            throw new ApiError(500, "An unexpected error occurred: " + e.getMessage(), null, null, 0);
        }
    }

    /** Looks an entity up by id or by its endpoint key. */
    public static Map<String, Object> find(Reader r, String kind, String idOrKey) {
        EntityDef ent = Entities.get(kind);
        if (ent == null) return null;
        if (U.isUuid(idOrKey)) {
            Map<String, Object> e = r.get(kind, idOrKey.toLowerCase());
            if (e != null) return e;
        }
        if (ent.endpointKey == null) return null;
        for (Map<String, Object> e : r.list(kind)) if (idOrKey.equals(e.get(ent.endpointKey))) return e;
        return null;
    }

    /** Kong's basic-auth hashing, so credentials exported from Kong keep working. */
    public static String hashBasicPassword(String consumerId, String password) {
        try {
            return U.hex(MessageDigest.getInstance("SHA-1").digest((password + consumerId).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static Page page(Reader r, String kind, Predicate<Map<String, Object>> match, int size, String offset, List<String> tags, boolean tagsOr) {
        String after = "";
        if (offset != null && !offset.isEmpty()) {
            try {
                after = new String(Base64.getUrlDecoder().decode(offset), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw ApiError.invalidOffset(offset);
            }
            if (!U.isUuid(after)) throw ApiError.invalidOffset(offset);
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> e : r.list(kind)) {
            if (U.id(e).compareTo(after) <= 0) continue;
            if (match != null && !match.test(e)) continue;
            if (tags != null && !tags.isEmpty() && !hasTags(e, tags, tagsOr)) continue;
            if (out.size() == size) {
                String last = U.id(out.get(out.size() - 1));
                return new Page(out, Base64.getUrlEncoder().withoutPadding().encodeToString(last.getBytes(StandardCharsets.UTF_8)));
            }
            out.add(e);
        }
        return new Page(out, null);
    }

    private static boolean hasTags(Map<String, Object> e, List<String> tags, boolean or) {
        List<String> have = U.strings(e.get("tags"));
        for (String want : tags) {
            boolean found = have.contains(want);
            if (found && or) return true;
            if (!found && !or) return false;
        }
        return !or;
    }

    private static List<List<String>> uniqueSets(EntityDef ent) {
        List<List<String>> sets = new ArrayList<>();
        for (Field f : ent.fields) if (f.unique) sets.add(List.of(f.name));
        sets.addAll(ent.uniques);
        if (ent.name.equals("plugins")) sets.add(List.of("consumer", "name", "route", "service"));
        return sets;
    }

    /** A write transaction with entity semantics. */
    public final class Txn implements Reader {
        public final Tx tx;
        private final Map<String, Map<String, String>> uniq = new HashMap<>();
        /** Stores secrets as given (already hashed), like "_transform: false" in Kong's declarative format. */
        public boolean noTransform;

        Txn(Tx tx) { this.tx = tx; }

        @Override
        public Map<String, Object> get(String kind, String id) { return tx.get(kind, id); }

        @Override
        public List<Map<String, Object>> list(String kind) { return tx.list(kind); }

        private String uniqKey(Map<String, Object> doc, List<String> fields, boolean[] some) {
            StringBuilder sb = new StringBuilder();
            for (String f : fields) {
                Object v = doc.get(f);
                if (v == null) {
                    sb.append("\u0001null");
                } else {
                    some[0] = true;
                    sb.append(v instanceof String s ? s : v instanceof Map<?, ?> ? U.refId(v) : ApiError.lua(v));
                }
                sb.append('\u0000');
            }
            return sb.toString();
        }

        private Map<String, String> index(String kind, List<String> fields) {
            return uniq.computeIfAbsent(kind + "\u0000" + String.join(",", fields), n -> {
                Map<String, String> idx = new HashMap<>();
                for (Map<String, Object> e : list(kind)) {
                    boolean[] some = new boolean[1];
                    String k = uniqKey(e, fields, some);
                    if (some[0]) idx.put(k, U.id(e));
                }
                return idx;
            });
        }

        private void dropIndexes(String kind) { uniq.keySet().removeIf(n -> n.startsWith(kind + "\u0000")); }

        private void checkUnique(EntityDef ent, Map<String, Object> doc) {
            String id = U.id(doc);
            for (List<String> set : uniqueSets(ent)) {
                boolean[] some = new boolean[1];
                String k = uniqKey(doc, set, some);
                if (!some[0] && set.size() == 1) continue;
                String other = index(ent.name, set).get(k);
                if (other != null && !other.equals(id)) {
                    Map<String, Object> fields = new LinkedHashMap<>();
                    for (String f : set) fields.put(f, doc.get(f));
                    throw ApiError.unique(fields);
                }
            }
        }

        private void store(EntityDef ent, Map<String, Object> doc, boolean replacing) {
            if (replacing) {
                dropIndexes(ent.name);
            } else {
                for (List<String> set : uniqueSets(ent)) {
                    Map<String, String> idx = uniq.get(ent.name + "\u0000" + String.join(",", set));
                    if (idx == null) continue;
                    boolean[] some = new boolean[1];
                    String k = uniqKey(doc, set, some);
                    if (some[0] || set.size() > 1) idx.put(k, U.id(doc));
                }
            }
            tx.put(ent.name, U.id(doc), doc);
        }

        /** Overlays in on old; records (and plugin config) merge recursively. */
        private Map<String, Object> merge(List<Field> fields, Map<String, Object> old, Map<String, Object> in) {
            Map<String, Object> out = new LinkedHashMap<>(old);
            for (Map.Entry<String, Object> en : in.entrySet()) {
                String k = en.getKey();
                Field f = null;
                if (fields != null) for (Field x : fields) if (k.equals(x.name)) f = x;
                Map<String, Object> om = U.map(old.get(k)), nm = U.map(en.getValue());
                if (om != null && nm != null && (f == null || Field.RECORD.equals(f.type) || (Field.ANY.equals(f.type) && k.equals("config")))) {
                    out.put(k, merge(f == null ? null : f.fields, om, nm));
                } else {
                    out.put(k, en.getValue());
                }
            }
            return out;
        }

        /** Validates input and returns the document to store. snisOut receives certificate SNIs when given. */
        private Map<String, Object> prepare(EntityDef ent, Map<String, Object> in, Map<String, Object> old, boolean lenient, List<List<String>> snisOut) {
            Map<String, Object> src = new LinkedHashMap<>(in);
            if (ent.transform != null) ent.transform.accept(src);
            if (ent.name.equals("certificates") && src.containsKey("snis")) {
                Object raw = src.remove("snis");
                List<String> snis = new ArrayList<>();
                if (raw instanceof List<?> l) {
                    for (Object x : l) {
                        if (!(x instanceof String s)) throw ApiError.field("snis", "expected a string");
                        snis.add(s);
                    }
                } else if (raw instanceof String s) {
                    snis.add(s);
                } else if (raw != null) {
                    throw ApiError.field("snis", "expected an array");
                }
                snisOut.add(snis);
            }
            boolean pwGiven = in.containsKey("password");

            Map<String, Object> errs = new LinkedHashMap<>();
            Map<String, Object> doc = Schema.process(ent.fields, src, lenient, errs);
            String id = U.str(doc.get("id"));
            if (id != null && !id.isEmpty()) {
                if (!U.isUuid(id)) errs.put("id", "expected a valid UUID");
                doc.put("id", id.toLowerCase());
            } else {
                doc.put("id", old != null ? old.get("id") : U.uuid());
            }
            long ms = System.currentTimeMillis();
            double now = ent.msTime ? ms / 1000.0 : (double) (ms / 1000);
            if (old != null && old.get("created_at") != null) doc.put("created_at", old.get("created_at"));
            else if (doc.get("created_at") == null) doc.put("created_at", now);
            if (ent.field("updated_at") != null) doc.put("updated_at", now);

            if (ent.name.equals("plugins") && !errs.containsKey("name")) {
                String name = U.str(doc.get("name"));
                PluginInfo info = plugins.apply(name);
                if (info == null) {
                    errs.put("name", "plugin '" + name + "' not enabled; add it to the 'plugins' configuration property");
                } else {
                    Object rawCfg = doc.get("config");
                    Map<String, Object> cfg = U.map(rawCfg);
                    if (rawCfg != null && cfg == null) {
                        errs.put("config", "expected a record");
                    } else {
                        Map<String, Object> perrs = new LinkedHashMap<>();
                        Map<String, Object> pc = Schema.process(info.fields(), cfg == null ? new LinkedHashMap<>() : cfg, lenient, perrs);
                        if (perrs.isEmpty() && info.validate() != null) {
                            Map<String, Object> more = info.validate().apply(pc);
                            if (more != null) perrs.putAll(more);
                        }
                        if (!perrs.isEmpty()) errs.put("config", perrs);
                        doc.put("config", pc);
                    }
                    if (info.noConsumer() && doc.get("consumer") != null) errs.put("consumer", "value must be null");
                }
            }
            if (!errs.isEmpty()) throw ApiError.schema(errs);

            for (Field f : ent.fields) {
                if (!Field.FOREIGN.equals(f.type) || doc.get(f.name) == null) continue;
                Map<String, Object> ref = U.map(doc.get(f.name));
                Map<String, Object> target = null;
                if (ref.get("id") instanceof String rid) {
                    target = get(f.reference, rid.toLowerCase());
                } else {
                    outer:
                    for (Map.Entry<String, Object> en : ref.entrySet()) {
                        for (Map<String, Object> e : list(f.reference)) {
                            if (en.getValue() != null && en.getValue().equals(e.get(en.getKey()))) {
                                target = e;
                                break outer;
                            }
                        }
                    }
                }
                if (target == null) throw ApiError.foreignKey(f.name, ref, f.reference);
                doc.put(f.name, U.obj("id", target.get("id")));
            }

            if (ent.check != null) {
                EntityDef.Problems p = ent.check.apply(doc);
                if (p != null) {
                    Map<String, Object> fe = new LinkedHashMap<>();
                    if (p.fields() != null) fe.putAll(p.fields());
                    if (p.entity() != null && !p.entity().isEmpty()) fe.put("@entity", new ArrayList<Object>(p.entity()));
                    if (!fe.isEmpty()) throw ApiError.schema(fe);
                }
            }

            switch (ent.name) {
                case "certificates" -> {
                    try {
                        Pem.keyPair((String) doc.get("cert"), (String) doc.get("key"));
                    } catch (Exception e) {
                        throw ApiError.field("@entity", new ArrayList<Object>(List.of("certificate does not match key: " + e.getMessage())));
                    }
                }
                case "ca_certificates" -> {
                    try {
                        doc.put("cert_digest", U.hex(U.sha256(Pem.certificates((String) doc.get("cert")).get(0).getEncoded())));
                    } catch (Exception e) {
                        throw ApiError.field("cert", "invalid certificate: " + e.getMessage());
                    }
                }
                default -> { }
            }
            if (ent.name.equals("keyauth_credentials") && doc.get("key") == null) doc.put("key", U.randomString(32));
            if (ent.name.equals("jwt_secrets")) {
                if (doc.get("key") == null) doc.put("key", U.randomString(32));
                if (doc.get("secret") == null) doc.put("secret", U.randomString(32));
            }
            if (ent.name.equals("basicauth_credentials") && (old == null || pwGiven) && !noTransform) {
                doc.put("password", hashBasicPassword(U.refId(doc.get("consumer")), (String) doc.get("password")));
            }
            checkUnique(ent, doc);
            return doc;
        }

        private void syncSnis(Map<String, Object> cert, List<List<String>> holder) {
            if (holder.isEmpty()) return;
            List<String> names = holder.get(0);
            List<String> want = new ArrayList<>(names);
            String certId = U.id(cert);
            for (Map<String, Object> s : list("snis")) {
                String name = U.str(s.get("name"));
                boolean mine = U.refId(s.get("certificate")).equals(certId);
                if (mine && !want.contains(name)) {
                    tx.delete("snis", U.id(s));
                    dropIndexes("snis");
                } else if (mine) {
                    want.remove(name);
                } else if (want.contains(name)) {
                    throw ApiError.field("snis", name + " already associated with existing certificate '" + U.refId(s.get("certificate")) + "'");
                }
            }
            for (String n : want) insert("snis", U.obj("name", n, "certificate", U.obj("id", certId)), false);
        }

        /** Creates a new entity. */
        public Map<String, Object> insert(String kind, Map<String, Object> in, boolean lenient) {
            EntityDef ent = Entities.get(kind);
            List<List<String>> snis = new ArrayList<>();
            Map<String, Object> doc = prepare(ent, in, null, lenient, snis);
            if (get(kind, U.id(doc)) != null) throw ApiError.primaryKey(U.id(doc));
            store(ent, doc, false);
            syncSnis(doc, snis);
            return doc;
        }

        /** Overwrites old with in (PUT), keeping the id and creation time. Inserts when old is null. */
        public Map<String, Object> replace(String kind, Map<String, Object> old, Map<String, Object> in, boolean lenient) {
            if (old == null) return insert(kind, in, lenient);
            EntityDef ent = Entities.get(kind);
            Map<String, Object> src = new LinkedHashMap<>(in);
            src.put("id", old.get("id"));
            List<List<String>> snis = new ArrayList<>();
            Map<String, Object> doc = prepare(ent, src, old, lenient, snis);
            store(ent, doc, true);
            syncSnis(doc, snis);
            return doc;
        }

        /** Merges in into old (PATCH). */
        public Map<String, Object> patch(String kind, Map<String, Object> old, Map<String, Object> in, boolean lenient) {
            EntityDef ent = Entities.get(kind);
            Map<String, Object> src = new LinkedHashMap<>(in);
            if (ent.transform != null) ent.transform.accept(src);
            Map<String, Object> merged = merge(ent.fields, old, src);
            merged.put("id", old.get("id"));
            List<List<String>> snis = new ArrayList<>();
            boolean keepHash = kind.equals("basicauth_credentials") && !in.containsKey("password");
            boolean saved = noTransform;
            if (keepHash) noTransform = true;
            Map<String, Object> doc;
            try {
                doc = prepare(ent, merged, old, lenient, snis);
            } finally {
                noTransform = saved;
            }
            store(ent, doc, true);
            syncSnis(doc, snis);
            return doc;
        }

        /** Removes an entity, cascading or refusing as the schema dictates. */
        public void delete(String kind, String id) {
            if (get(kind, id) == null) return;
            List<String[]> cascade = new ArrayList<>();
            for (EntityDef ent : Entities.all()) {
                for (Field f : ent.fields) {
                    if (!Field.FOREIGN.equals(f.type) || !kind.equals(f.reference)) continue;
                    for (Map<String, Object> e : list(ent.name)) {
                        if (!U.refId(e.get(f.name)).equals(id)) continue;
                        if (!"cascade".equals(f.onDelete)) throw ApiError.referencedBy(kind, ent.name);
                        cascade.add(new String[] {ent.name, U.id(e)});
                    }
                }
            }
            tx.delete(kind, id);
            dropIndexes(kind);
            for (String[] d : cascade) delete(d[0], d[1]);
        }
    }
}
