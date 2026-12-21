package kong4j.plugin;

import java.util.List;
import java.util.Map;

/** Indexed, lock-free access to the configuration snapshot a request is served from. */
public interface Lookup {
    Map<String, Object> entity(String kind, String id);

    /** The first entity whose field equals value. Foreign fields are compared by referenced id. */
    Map<String, Object> by(String kind, String field, String value);

    List<Map<String, Object>> allBy(String kind, String field, String value);
}
