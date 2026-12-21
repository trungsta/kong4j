package kong4j.plugin;

import java.util.List;
import java.util.Map;

import kong4j.util.U;

/** A validated plugin config with typed accessors. */
public record Cfg(Map<String, Object> m) {
    public Cfg { if (m == null) m = Map.of(); }

    public String str(String k) { String s = U.str(m.get(k)); return s == null ? "" : s; }
    public boolean bool(String k) { return U.bool(m.get(k)); }
    public boolean has(String k) { return m.get(k) != null; }
    public int integer(String k) { return U.intOr(m.get(k), 0); }
    public double dbl(String k) { return U.dblOr(m.get(k), 0); }
    public Cfg rec(String k) { return new Cfg(U.map(m.get(k))); }
    public List<String> strings(String k) { return U.strings(m.get(k)); }
    public String first(String k) { List<String> l = strings(k); return l.isEmpty() ? "" : l.get(0); }
    public Object get(String k) { return m.get(k); }
}
