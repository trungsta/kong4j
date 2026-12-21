package kong4j.store;

import java.util.List;
import java.util.Map;

/** Read access shared by {@link Db} and {@link Tx}. */
public interface Reader {
    Map<String, Object> get(String kind, String id);

    /** All entities of a kind, ordered by id. */
    List<Map<String, Object>> list(String kind);
}
