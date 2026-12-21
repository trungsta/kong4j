package kong4j.plugin;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;

import kong4j.schema.Field;
import kong4j.util.Hdr;

/** The contract between the proxy and its plugins. */
public final class Plugin {
    private Plugin() {}

    /** Runs before the request is proxied. */
    public interface Accesser { void access(Ctx c) throws Exception; }

    /** Runs on every response, proxied or generated. */
    public interface HeaderFilter { void headerFilter(Ctx c, Hdr headers, int status); }

    /** May rewrite a proxied response. */
    public interface BodyFilter { void bodyFilter(Ctx c, Upstream resp) throws Exception; }

    /** Runs after the response has been sent. */
    public interface Logger { void log(Ctx c); }

    /** Called when a plugin instance is retired. */
    public interface Closer { void close(); }

    /** An upstream response on its way to the client. */
    public static final class Upstream {
        public int status;
        public Hdr headers;
        public InputStream body;
        /** -1 when unknown (the response is then sent chunked). */
        public long length = -1;
    }

    public interface Factory {
        Object create(Map<String, Object> entity, Cfg cfg) throws Exception;
    }

    /** Describes an installed plugin. */
    public static final class Def {
        public final String name;
        public final int priority;
        public List<Field> fields = new ArrayList<>();
        public Function<Map<String, Object>, Map<String, Object>> validate;
        public boolean noConsumer;
        public Factory factory;

        public Def(String name, int priority) {
            this.name = name;
            this.priority = priority;
        }

        public Def fields(Field... fs) { fields.addAll(List.of(fs)); return this; }
        public Def validate(Function<Map<String, Object>, Map<String, Object>> v) { validate = v; return this; }
        public Def noConsumer() { noConsumer = true; return this; }
        public Def factory(Factory f) { factory = f; return this; }
    }

    private static final Map<String, Def> REGISTRY = new TreeMap<>();

    public static synchronized void register(Def d) { REGISTRY.put(d.name, d); }

    public static Def get(String name) { return REGISTRY.get(name); }

    public static List<String> names() { return new ArrayList<>(REGISTRY.keySet()); }
}
