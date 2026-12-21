package kong4j.store;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import kong4j.util.Json;
import kong4j.util.U;

/**
 * Stores the configuration in PostgreSQL so that any number of stateless
 * gateway nodes can share it. Writes take a transaction-scoped advisory
 * lock, which serialises admin writes cluster-wide (they are rare) and gives
 * every change set one strictly increasing revision that other nodes use to
 * catch up incrementally.
 */
public final class PgBackend implements Backend {
    private static final long LOCK_KEY = 0x6b6f6e67346aL; // "kong4j"
    private final String url;
    private final Properties props;
    private Connection conn;
    private volatile boolean closed;
    private Thread listener;

    public PgBackend(String jdbcUrl, String user, String password) throws SQLException {
        this.url = jdbcUrl;
        this.props = new Properties();
        if (user != null) props.setProperty("user", user);
        if (password != null) props.setProperty("password", password);
        migrate();
    }

    private Connection open() throws SQLException { return DriverManager.getConnection(url, props); }

    private synchronized Connection conn() throws SQLException {
        if (conn == null || !conn.isValid(2)) {
            if (conn != null) try { conn.close(); } catch (SQLException ignored) { /* already broken */ }
            conn = open();
        }
        return conn;
    }

    private void migrate() throws SQLException {
        Connection c = conn();
        c.setAutoCommit(false);
        try (Statement st = c.createStatement()) {
            st.execute("SELECT pg_advisory_xact_lock(" + LOCK_KEY + ")");
            st.execute("CREATE TABLE IF NOT EXISTS kong4j_entities (kind text NOT NULL, id text NOT NULL, data jsonb, rev bigint NOT NULL, "
                + "changed_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (kind, id))");
            st.execute("CREATE INDEX IF NOT EXISTS kong4j_entities_rev ON kong4j_entities (rev)");
            st.execute("CREATE TABLE IF NOT EXISTS kong4j_meta (k text PRIMARY KEY, v bigint NOT NULL)");
            st.execute("INSERT INTO kong4j_meta (k, v) VALUES ('rev', 1) ON CONFLICT DO NOTHING");
            // Tombstones only matter to nodes that are running and behind.
            st.execute("DELETE FROM kong4j_entities WHERE data IS NULL AND changed_at < now() - interval '7 days'");
            c.commit();
        } catch (SQLException e) {
            c.rollback();
            throw e;
        } finally {
            c.setAutoCommit(true);
        }
    }

    @Override
    public boolean shared() { return true; }

    private static long currentRev(Connection c) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("SELECT v FROM kong4j_meta WHERE k = 'rev'")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static Fetched fetch(Connection c, long since) throws SQLException {
        long rev = currentRev(c);
        List<Change> out = new ArrayList<>();
        if (rev <= since) return new Fetched(out, rev);
        String q = "SELECT kind, id, data::text FROM kong4j_entities WHERE rev > ? AND rev <= ?" + (since == 0 ? " AND data IS NOT NULL" : "");
        try (PreparedStatement ps = c.prepareStatement(q)) {
            ps.setLong(1, since);
            ps.setLong(2, rev);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String raw = rs.getString(3);
                    out.add(new Change(rs.getString(1), rs.getString(2), raw == null ? null : U.map(Json.parse(raw))));
                }
            }
        }
        return new Fetched(out, rev);
    }

    @Override
    public synchronized Fetched fetch(long since) throws SQLException {
        Connection c = conn();
        if (since > 0 && currentRev(c) <= since) return new Fetched(List.of(), since); // cheap when nothing changed
        // One consistent snapshot of the revision and the rows.
        c.setAutoCommit(false);
        try {
            c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            Fetched f = fetch(c, since);
            c.commit();
            return f;
        } catch (SQLException e) {
            c.rollback();
            throw e;
        } finally {
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            c.setAutoCommit(true);
        }
    }

    @Override
    public synchronized long write(long since, Writer fn) throws Exception {
        Connection c = conn();
        c.setAutoCommit(false);
        try {
            try (Statement st = c.createStatement()) {
                st.execute("SELECT pg_advisory_xact_lock(" + LOCK_KEY + ")");
            }
            Fetched missed = fetch(c, since);
            List<Change> changes = fn.apply(missed.changes(), missed.rev());
            long rev = missed.rev();
            if (!changes.isEmpty()) {
                rev++;
                try (PreparedStatement ps = c.prepareStatement("INSERT INTO kong4j_entities (kind, id, data, rev, changed_at) VALUES (?, ?, ?::jsonb, ?, now()) "
                    + "ON CONFLICT (kind, id) DO UPDATE SET data = EXCLUDED.data, rev = EXCLUDED.rev, changed_at = now()")) {
                    for (Change ch : changes) {
                        ps.setString(1, ch.kind());
                        ps.setString(2, ch.id());
                        ps.setString(3, ch.data() == null ? null : Json.write(ch.data()));
                        ps.setLong(4, rev);
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
                try (Statement st = c.createStatement()) {
                    st.execute("UPDATE kong4j_meta SET v = " + rev + " WHERE k = 'rev'");
                    st.execute("SELECT pg_notify('kong4j_changes', '" + rev + "')");
                }
            }
            c.commit();
            return rev;
        } catch (Exception e) {
            try { c.rollback(); } catch (SQLException ignored) { /* connection is gone */ }
            throw e;
        } finally {
            try { c.setAutoCommit(true); } catch (SQLException ignored) { /* connection is gone */ }
        }
    }

    /**
     * Calls onChange whenever another node commits a change, and every
     * pollMillis as a safety net in case a notification is lost.
     */
    public void listen(long pollMillis, Runnable onChange) {
        listener = Thread.ofPlatform().daemon().name("kong4j-pg-listen").start(() -> {
            Connection lc = null;
            long last = System.currentTimeMillis();
            while (!closed) {
                try {
                    if (lc == null || !lc.isValid(2)) {
                        lc = open();
                        try (Statement st = lc.createStatement()) {
                            st.execute("LISTEN kong4j_changes");
                        }
                    }
                    org.postgresql.PGNotification[] n = lc.unwrap(org.postgresql.PGConnection.class).getNotifications(500);
                    long now = System.currentTimeMillis();
                    if ((n != null && n.length > 0) || now - last >= pollMillis) {
                        last = now;
                        onChange.run();
                    }
                } catch (Exception e) {
                    lc = null;
                    try { Thread.sleep(1000); } catch (InterruptedException ie) { return; }
                }
            }
        });
    }

    public synchronized void ping() throws SQLException {
        try (Statement st = conn().createStatement()) {
            st.execute("SELECT 1");
        }
    }

    @Override
    public synchronized void close() {
        closed = true;
        if (listener != null) listener.interrupt();
        try {
            if (conn != null) conn.close();
        } catch (SQLException ignored) {
            // nothing useful to do
        }
    }
}
