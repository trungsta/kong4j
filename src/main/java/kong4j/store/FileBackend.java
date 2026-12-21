package kong4j.store;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import kong4j.util.Json;
import kong4j.util.U;

/**
 * The embedded datastore: an append-only JSON-lines log that is compacted on
 * start-up. With a null path everything is kept in memory only.
 */
public final class FileBackend implements Backend {
    private final Path path;
    private FileChannel log;
    private long rev;

    public FileBackend(Path path) throws IOException {
        this.path = path;
        if (path != null && path.getParent() != null) Files.createDirectories(path.getParent());
    }

    public static FileBackend memory() {
        try {
            return new FileBackend(null);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public boolean shared() { return false; }

    private static String line(Change c) {
        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("k", c.kind());
        rec.put("i", c.id());
        rec.put("d", c.data());
        return Json.write(rec) + "\n";
    }

    @Override
    public synchronized Fetched fetch(long since) throws IOException {
        if (path == null || log != null) return new Fetched(List.of(), rev);
        Map<String, Change> state = new LinkedHashMap<>();
        if (Files.exists(path)) {
            try (BufferedReader r = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
                String l;
                while ((l = r.readLine()) != null) {
                    if (l.isBlank()) continue;
                    try {
                        Map<String, Object> rec = Json.parseObject(l);
                        String k = U.str(rec.get("k")), i = U.str(rec.get("i"));
                        if (k == null || i == null) continue;
                        Map<String, Object> d = U.map(rec.get("d"));
                        if (d == null) state.remove(k + "\u0000" + i);
                        else state.put(k + "\u0000" + i, new Change(k, i, d));
                    } catch (Json.ParseException torn) {
                        // a torn final line from a crash is ignored
                    }
                }
            }
        }
        // Compact: rewrite the live set, then swap it in.
        Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
        try (BufferedWriter w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
            for (Change c : state.values()) w.write(line(c));
        }
        Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
        log = FileChannel.open(path, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
        rev = 1;
        return new Fetched(new ArrayList<>(state.values()), rev);
    }

    @Override
    public synchronized long write(long since, Writer fn) throws Exception {
        List<Change> changes = fn.apply(List.of(), rev);
        if (log != null && !changes.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (Change c : changes) sb.append(line(c));
            ByteBuffer buf = ByteBuffer.wrap(sb.toString().getBytes(StandardCharsets.UTF_8));
            while (buf.hasRemaining()) log.write(buf);
            log.force(false);
        }
        return ++rev;
    }

    @Override
    public synchronized void close() {
        try {
            if (log != null) log.close();
        } catch (IOException ignored) {
            // nothing useful to do
        }
    }
}
