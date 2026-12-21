package kong4j.store;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * The in-memory view of the configuration. Every node keeps the full
 * configuration in memory (reads never touch the database) and persists
 * writes through a {@link Backend}. Stored entities are immutable: writers
 * put a fresh map.
 */
public final class Db implements Reader {
    public interface Work {
        void run(Tx tx) throws Exception;
    }

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final ReentrantLock writeLock = new ReentrantLock();
    private final Map<String, TreeMap<String, Map<String, Object>>> data = new HashMap<>();
    private final List<Runnable> subscribers = new CopyOnWriteArrayList<>();
    private final AtomicLong generation = new AtomicLong();
    private final Backend backend;
    private long rev;

    public Db(Backend backend) throws Exception {
        this.backend = backend;
        Backend.Fetched f = backend.fetch(0);
        apply(f.changes(), f.rev());
    }

    public Backend backend() { return backend; }

    /** Increases every time the configuration changes. */
    public long generation() { return generation.get(); }

    /** Registers fn to be called (synchronously) after each change. */
    public void subscribe(Runnable fn) { subscribers.add(fn); }

    private void apply(List<Backend.Change> changes, long newRev) {
        lock.writeLock().lock();
        try {
            for (Backend.Change c : changes) {
                if (c.data() == null) {
                    TreeMap<String, Map<String, Object>> m = data.get(c.kind());
                    if (m != null) m.remove(c.id());
                } else {
                    data.computeIfAbsent(c.kind(), k -> new TreeMap<>()).put(c.id(), c.data());
                }
            }
            if (newRev > rev) rev = newRev;
        } finally {
            lock.writeLock().unlock();
        }
        if (!changes.isEmpty()) {
            generation.incrementAndGet();
            for (Runnable r : subscribers) r.run();
        }
    }

    private long rev() {
        lock.readLock().lock();
        try {
            return rev;
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Pulls changes written by other nodes. */
    public void sync() throws Exception {
        if (!backend.shared()) return;
        writeLock.lock();
        try {
            Backend.Fetched f = backend.fetch(rev());
            apply(f.changes(), f.rev());
        } finally {
            writeLock.unlock();
        }
    }

    @Override
    public Map<String, Object> get(String kind, String id) {
        lock.readLock().lock();
        try {
            TreeMap<String, Map<String, Object>> m = data.get(kind);
            return m == null ? null : m.get(id);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public List<Map<String, Object>> list(String kind) {
        lock.readLock().lock();
        try {
            TreeMap<String, Map<String, Object>> m = data.get(kind);
            return m == null ? new ArrayList<>() : new ArrayList<>(m.values());
        } finally {
            lock.readLock().unlock();
        }
    }

    public int count(String kind) {
        lock.readLock().lock();
        try {
            TreeMap<String, Map<String, Object>> m = data.get(kind);
            return m == null ? 0 : m.size();
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Runs work in a write transaction. If it throws, nothing is persisted.
     * Writes are serialised across the whole cluster, so uniqueness and
     * foreign-key checks done inside work are safe.
     */
    public void update(Work work) throws Exception {
        writeLock.lock();
        try {
            List<Backend.Change> out = new ArrayList<>();
            long newRev = backend.write(rev(), (missed, r) -> {
                apply(missed, r);
                Tx tx = new Tx(this);
                work.run(tx);
                out.addAll(tx.order);
                return out;
            });
            apply(out, newRev);
        } finally {
            writeLock.unlock();
        }
    }
}
