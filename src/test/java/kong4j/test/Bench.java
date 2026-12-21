package kong4j.test;

import static kong4j.test.T.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import kong4j.util.U;

/**
 * A rough throughput measurement: java -cp ... kong4j.test.Bench [requests] [concurrency].
 * The load generator and the upstream share the machine with the gateway, so treat the numbers as a floor.
 */
public final class Bench {
    private Bench() {}

    private static void run(String name, int total, int workers, Consumer<Env> setup, String... headers) throws Exception {
        try (Env e = new Env()) {
            e.route("bench", "paths", U.arr("/bench"));
            if (setup != null) setup.accept(e);
            HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(e.proxy + "/bench/items"));
            for (int i = 0; i < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
            HttpRequest req = b.build();
            for (int phase = 0; phase < 2; phase++) { // the first phase warms the JIT up
                AtomicInteger left = new AtomicInteger(phase == 0 ? total / 2 : total), errors = new AtomicInteger();
                long t0 = System.nanoTime();
                List<Thread> threads = new ArrayList<>();
                for (int w = 0; w < workers; w++) {
                    threads.add(Thread.ofVirtual().start(() -> {
                        while (left.getAndDecrement() > 0) {
                            try {
                                if (client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode() != 200) errors.incrementAndGet();
                            } catch (Exception ex) {
                                errors.incrementAndGet();
                            }
                        }
                    }));
                }
                for (Thread t : threads) t.join();
                double secs = (System.nanoTime() - t0) / 1e9;
                if (phase == 1) System.out.printf("%-34s %,8.0f requests/s  (%d requests, %d errors)%n", name, total / secs, total, errors.get());
            }
        }
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        java.util.logging.Logger.getLogger("kong4j").setLevel(java.util.logging.Level.SEVERE);
        int total = args.length > 0 ? Integer.parseInt(args[0]) : 100_000, workers = args.length > 1 ? Integer.parseInt(args[1]) : 64;
        run("plain route", total, workers, null);
        run("key-auth + rate-limit + corr-id", total, workers, e -> {
            e.must(201, "POST", "/consumers", U.obj("username", "bench"));
            e.must(201, "POST", "/consumers/bench/key-auth", U.obj("key", "bench-key"));
            e.plugin("", "key-auth", null);
            e.plugin("", "rate-limiting", U.obj("second", 100000000));
            e.plugin("", "correlation-id", null);
        }, "apikey", "bench-key");
        run("1,000 routes", total, workers, e -> {
            List<Object> routes = new ArrayList<>();
            for (int i = 0; i < 1000; i++) routes.add(U.obj("name", "r" + i, "paths", U.arr("/svc" + i), "hosts", U.arr("h" + i % 50 + ".test")));
            routes.add(U.obj("name", "bench", "paths", U.arr("/bench")));
            e.must(201, "POST", "/config", U.obj("services", U.arr(U.obj("name", "bench", "url", e.upstream, "routes", routes))));
        });
        System.exit(0);
    }
}
