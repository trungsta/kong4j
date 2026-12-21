package kong4j.store;

import java.util.List;
import java.util.Map;

/** Persists changes and lets nodes catch up with each other. */
public interface Backend extends AutoCloseable {
    /** A single upsert (data != null) or delete (data == null). */
    record Change(String kind, String id, Map<String, Object> data) {}

    record Fetched(List<Change> changes, long rev) {}

    interface Writer {
        /** Receives the changes this node has not seen yet; returns the changes to persist. */
        List<Change> apply(List<Change> missed, long rev) throws Exception;
    }

    /** Every change with a revision greater than since. */
    Fetched fetch(long since) throws Exception;

    /** Runs fn while holding the cluster-wide write lock; returns the new revision. */
    long write(long since, Writer fn) throws Exception;

    /** Whether other nodes may write to the same backend. */
    boolean shared();

    @Override
    void close();
}
