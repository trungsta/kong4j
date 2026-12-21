package kong4j.test;

import static kong4j.test.T.*;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import kong4j.admin.Auth;
import kong4j.store.FileBackend;
import kong4j.store.PgBackend;
import kong4j.util.U;

final class StoreTests {
    private StoreTests() {}

    static final class Skipped extends RuntimeException {
        Skipped(String m) { super(m); }
    }

    static void embedded() throws Exception {
        Path path = Files.createTempDirectory("kong4j").resolve("data").resolve("kong4j.db");
        long before;
        try (FileBackend fb = new FileBackend(path); Env e = new Env(fb, new Auth.Config())) {
            e.route("keep", "paths", U.arr("/keep"));
            e.must(201, "POST", "/services", U.obj("name", "gone", "host", "x.test"));
            e.must(204, "DELETE", "/services/gone", null);
            for (int i = 0; i < 20; i++) e.must(200, "PATCH", "/services/keep", U.obj("retries", i));
            before = Files.size(path);
        }
        // Restart: the log is replayed and compacted.
        try (FileBackend fb = new FileBackend(path); Env e = new Env(fb, new Auth.Config())) {
            expect("route survives", e.must(200, "GET", "/routes/keep", null).get("name"), "keep");
            check("route is served", e.req("GET", "/keep").status() != 404);
            expect("last write wins", e.must(200, "GET", "/services/keep", null).get("retries"), 19);
            expect("delete survives", e.call("GET", "/services/gone", null).status(), 404);
            check("log compacted", Files.size(path) < before);
        }
        // A torn last line (crash mid-write) must not prevent start-up.
        Files.writeString(path, "{\"k\":\"services\",\"i\":\"broken\",\"d\":{\"na", StandardOpenOption.APPEND);
        try (FileBackend fb = new FileBackend(path); Env e = new Env(fb, new Auth.Config())) {
            expect("starts after torn write", e.must(200, "GET", "/services/keep", null).get("retries"), 19);
        }
    }

    static void postgres() throws Exception {
        String url = System.getenv("KONG4J_TEST_PG");
        if (url == null || url.isEmpty()) throw new Skipped("set KONG4J_TEST_PG (jdbc url), KONG4J_TEST_PG_USER and KONG4J_TEST_PG_PASSWORD to run");
        String user = System.getenv("KONG4J_TEST_PG_USER"), pw = System.getenv("KONG4J_TEST_PG_PASSWORD");
        try (PgBackend ba = new PgBackend(url, user, pw); PgBackend bb = new PgBackend(url, user, pw); PgBackend bc = new PgBackend(url, user, pw);
             Env a = new Env(ba, new Auth.Config())) {
            a.must(201, "POST", "/config", U.obj("_format_version", "3.0")); // start from a clean slate
            try (Env b = new Env(bb, new Auth.Config())) {
                bb.listen(3_600_000, () -> {
                    try {
                        b.db.sync();
                    } catch (Exception ignored) {
                        // retried on the next notification
                    }
                });
                Thread.sleep(700); // let LISTEN attach

                a.route("shared", "paths", U.arr("/shared"));
                // Node B learns about it through LISTEN/NOTIFY, without polling.
                long deadline = System.currentTimeMillis() + 5000;
                while (b.req("GET", "/shared").status() != 200) {
                    if (System.currentTimeMillis() > deadline) throw new AssertionError("node B never saw the route created on node A");
                    Thread.sleep(20);
                }
                expect("b reads a's write", b.must(200, "GET", "/services/shared", null).get("name"), "shared");
                expect("cluster-wide unique", b.call("POST", "/services", U.obj("name", "shared", "host", "dup.test")).status(), 409);
                b.must(204, "DELETE", "/routes/shared", null);
                expect("a sees delete", a.must(200, "GET", "/routes", null).data().size(), 0);

                // Concurrent writers on both nodes never lose or duplicate anything.
                AtomicInteger conflicts = new AtomicInteger(), errors = new AtomicInteger();
                List<Thread> threads = new ArrayList<>();
                for (Env e : List.of(a, b)) {
                    threads.add(Thread.ofVirtual().start(() -> {
                        for (int i = 0; i < 25; i++) {
                            int status = e.call("POST", "/consumers", U.obj("username", "u" + i)).status();
                            if (status == 409) conflicts.incrementAndGet();
                            else if (status != 201) errors.incrementAndGet();
                        }
                    }));
                }
                for (Thread t : threads) t.join();
                expect("no errors", errors.get(), 0);
                expect("every name created exactly once", conflicts.get(), 25);
                expect("count on a", a.must(200, "GET", "/consumers?size=100", null).data().size(), 25);

                // A node started later loads everything.
                try (Env c = new Env(bc, new Auth.Config())) {
                    expect("fresh node", c.must(200, "GET", "/consumers?size=100", null).data().size(), 25);
                    expect("fresh node service", c.must(200, "GET", "/services/shared", null).get("name"), "shared");
                }
            }
        }
    }

    /** Implements just enough of RESP for the rate-limiting plugin. */
    private static ServerSocket fakeRedis() throws Exception {
        ServerSocket ss = new ServerSocket(0);
        Map<String, Integer> data = new ConcurrentHashMap<>();
        Thread.ofVirtual().start(() -> {
            while (!ss.isClosed()) {
                try {
                    Socket s = ss.accept();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                            OutputStream out = s.getOutputStream();
                            String line;
                            while ((line = in.readLine()) != null) {
                                int n = Integer.parseInt(line.substring(1));
                                String[] args = new String[n];
                                for (int i = 0; i < n; i++) {
                                    in.readLine();
                                    args[i] = in.readLine();
                                }
                                String reply = switch (args[0].toUpperCase()) {
                                    case "AUTH" -> args[n - 1].equals("redis-pass") ? "+OK\r\n" : "-WRONGPASS invalid password\r\n";
                                    case "GET" -> {
                                        Integer v = data.get(args[1]);
                                        yield v == null ? "$-1\r\n" : "$" + v.toString().length() + "\r\n" + v + "\r\n";
                                    }
                                    case "INCR" -> ":" + data.merge(args[1], 1, Integer::sum) + "\r\n";
                                    case "EXPIRE" -> ":1\r\n";
                                    default -> "-ERR unknown command\r\n";
                                };
                                out.write(reply.getBytes(StandardCharsets.UTF_8));
                                out.flush();
                            }
                        } catch (Exception closed) {
                            // client went away
                        }
                    });
                } catch (Exception closed) {
                    return;
                }
            }
        });
        return ss;
    }

    static void redis() throws Exception {
        // Two independent gateways share one Redis, so they share the limit.
        try (ServerSocket redis = fakeRedis(); Env a = new Env(); Env b = new Env(); Env c = new Env()) {
            for (Env e : List.of(a, b)) {
                e.route("r", "paths", U.arr("/r"));
                e.must(201, "POST", "/plugins", U.obj("id", "7b1f6e0e-5f6f-4f0e-9d53-1f2a3b4c5d6e", "name", "rate-limiting", "config",
                    U.obj("hour", 4, "policy", "redis", "limit_by", "ip", "redis", U.obj("host", "127.0.0.1", "port", redis.getLocalPort(), "password", "redis-pass"))));
            }
            int ok = 0;
            for (int i = 0; i < 6; i++) if ((i % 2 == 0 ? a : b).req("GET", "/r").status() == 200) ok++;
            expect("limit shared between nodes", ok, 4);
            expect("then limited", b.req("GET", "/r").status(), 429);

            // With Redis down, fault_tolerant decides.
            c.route("r", "paths", U.arr("/r"));
            Res pl = c.plugin("", "rate-limiting", U.obj("minute", 1, "policy", "redis", "redis", U.obj("host", "127.0.0.1", "port", 1, "timeout", 200)));
            expect("fail open", c.req("GET", "/r").status(), 200);
            c.must(200, "PATCH", "/plugins/" + pl.get("id"), U.obj("config", U.obj("fault_tolerant", false)));
            expect("fail closed", c.req("GET", "/r").status(), 500);
        }
    }
}
