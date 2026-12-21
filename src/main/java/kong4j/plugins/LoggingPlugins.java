package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Plugin;
import kong4j.schema.Field;
import kong4j.util.Hdr;
import kong4j.util.Json;
import kong4j.util.U;

/** http-log, file-log and prometheus. */
public final class LoggingPlugins {
    private LoggingPlugins() {}

    static Map<String, Object> flat(Hdr h) {
        Map<String, Object> out = new LinkedHashMap<>();
        h.entries().forEach((k, vs) -> {
            String name = k.toLowerCase();
            if (name.equals("authorization") || name.equals("proxy-authorization")) out.put(name, "REDACTED");
            else out.put(name, vs.size() == 1 ? vs.get(0) : new ArrayList<Object>(vs));
        });
        return out;
    }

    /** Builds a log entry in the shape of Kong's log serializer. */
    static Map<String, Object> serialize(Ctx c) {
        long total = (System.nanoTime() - c.startNanos) / 1_000_000;
        Map<String, Object> q = new LinkedHashMap<>();
        Ctx.parseQuery(c.rawQuery).forEach((k, vs) -> q.put(k, vs.size() == 1 ? vs.get(0) : new ArrayList<Object>(vs)));
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("request", U.obj("id", c.requestId, "method", c.method, "uri", c.requestUri(), "url", c.scheme + "://" + c.host + c.requestUri(),
            "size", Math.max(c.contentLength, 0), "querystring", q, "headers", flat(c.headers)));
        entry.put("response", U.obj("status", c.status, "size", c.bytesSent));
        entry.put("latencies", U.obj("request", total, "proxy", c.upstreamLatencyMs, "kong", total - c.upstreamLatencyMs));
        entry.put("client_ip", c.clientIp);
        entry.put("started_at", (double) c.startMillis);
        entry.put("upstream_uri", c.upstreamPath);
        entry.put("route", c.route);
        entry.put("service", c.service);
        if (c.upstreamAddr != null) {
            entry.put("tries", U.arr(U.obj("balancer_latency", 0, "ip", c.upstreamAddr)));
            entry.put("upstream_status", Integer.toString(c.upstreamStatus));
        }
        if (c.consumer != null) entry.put("consumer", c.consumer);
        return entry;
    }

    static final class HttpLog implements Plugin.Logger, Plugin.Closer {
        final String endpoint, method, contentType;
        final Map<String, String> headers = new LinkedHashMap<>();
        final HttpClient client;
        final int batch, retries;
        final long delayMs;
        final ArrayBlockingQueue<String> queue;
        volatile boolean closed;

        HttpLog(Cfg cfg) {
            Cfg q = cfg.rec("queue");
            endpoint = cfg.str("http_endpoint");
            method = cfg.str("method");
            contentType = cfg.str("content_type");
            client = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(Math.max(1, (long) cfg.dbl("timeout")))).version(HttpClient.Version.HTTP_1_1).build();
            batch = Math.max(1, q.integer("max_batch_size"));
            delayMs = (long) (q.dbl("max_coalescing_delay") * 1000);
            queue = new ArrayBlockingQueue<>(Math.max(1, q.integer("max_entries")));
            int r = 0;
            while ((1 << r) < (int) q.dbl("max_retry_time") && r < 10) r++;
            retries = r;
            if (cfg.get("headers") instanceof Map<?, ?> m) m.forEach((k, v) -> headers.put(String.valueOf(k), String.valueOf(v)));
            Thread.ofVirtual().name("kong4j-http-log").start(this::run);
        }

        @Override
        public void log(Ctx c) { queue.offer(Json.write(serialize(c))); } // queue full: drop rather than slow the proxy down

        @Override
        public void close() { closed = true; }

        private void flush(List<String> pending) {
            if (pending.isEmpty()) return;
            String body = batch <= 1 ? pending.get(0) : "[" + String.join(",", pending) + "]";
            pending.clear();
            for (int attempt = 0; attempt <= retries; attempt++) {
                try {
                    HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(endpoint)).timeout(Duration.ofSeconds(10)).header("Content-Type", contentType)
                        .method(method, HttpRequest.BodyPublishers.ofString(body));
                    headers.forEach(b::header);
                    if (client.send(b.build(), HttpResponse.BodyHandlers.discarding()).statusCode() < 500) return;
                } catch (Exception retry) {
                    // fall through to the back-off below
                }
                if (closed) return;
                try {
                    Thread.sleep(Math.min(1L << attempt, 30) * 1000);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }

        private void run() {
            List<String> pending = new ArrayList<>();
            long deadline = 0;
            while (!closed || !queue.isEmpty()) {
                try {
                    long wait = pending.isEmpty() ? 500 : Math.max(1, deadline - System.currentTimeMillis());
                    String entry = queue.poll(wait, TimeUnit.MILLISECONDS);
                    if (entry != null) {
                        if (pending.isEmpty()) deadline = System.currentTimeMillis() + delayMs;
                        pending.add(entry);
                    }
                    if (pending.size() >= batch || (!pending.isEmpty() && System.currentTimeMillis() >= deadline)) flush(pending);
                } catch (InterruptedException e) {
                    return;
                }
            }
            flush(pending);
        }
    }

    static final class FileLog implements Plugin.Logger, Plugin.Closer {
        final Path path;
        final boolean reopen;
        OutputStream out;

        FileLog(String path, boolean reopen) {
            this.path = Path.of(path);
            this.reopen = reopen;
        }

        @Override
        public synchronized void log(Ctx c) {
            try {
                if (out == null || reopen) {
                    close();
                    out = Files.newOutputStream(path, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                }
                out.write((Json.write(serialize(c)) + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
            } catch (IOException e) {
                out = null;
            }
        }

        @Override
        public synchronized void close() {
            try {
                if (out != null) out.close();
            } catch (IOException ignored) {
                // nothing useful to do
            }
            out = null;
        }
    }

    private static final ConcurrentHashMap<String, LongAdder> METRICS = new ConcurrentHashMap<>();
    private static final double[] EDGES = {1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000};

    private static void add(String key, long n) { METRICS.computeIfAbsent(key, k -> new LongAdder()).add(n); }

    private static String label(Map<String, Object> e) {
        if (e == null) return "";
        String n = U.str(e.get("name"));
        return n != null && !n.isEmpty() ? n : U.id(e);
    }

    record Prometheus(boolean perConsumer, boolean status, boolean latency, boolean bandwidth) implements Plugin.Logger {
        @Override
        public void log(Ctx c) {
            String base = "service=\"" + label(c.service) + "\",route=\"" + label(c.route) + "\"";
            String consumer = perConsumer && c.consumer != null ? U.strOr(c.consumer.get("username"), "") : "";
            if (status) {
                add("kong_http_requests_total{" + base + ",code=\"" + c.status + "\",source=\"" + (c.upstreamStatus != 0 ? "service" : "kong") + "\",consumer=\"" + consumer + "\"}", 1);
            }
            if (bandwidth) {
                add("kong_bandwidth_bytes{" + base + ",direction=\"egress\",consumer=\"" + consumer + "\"}", c.bytesSent);
                add("kong_bandwidth_bytes{" + base + ",direction=\"ingress\",consumer=\"" + consumer + "\"}", Math.max(c.contentLength, 0));
            }
            if (latency) {
                double ms = (System.nanoTime() - c.startNanos) / 1e6;
                for (double edge : EDGES) if (ms <= edge) add("kong_request_latency_ms_bucket{" + base + ",le=\"" + Json.number(edge) + "\"}", 1);
                add("kong_request_latency_ms_bucket{" + base + ",le=\"+Inf\"}", 1);
                add("kong_request_latency_ms_count{" + base + "}", 1);
                add("kong_request_latency_ms_sum{" + base + "}", (long) ms);
            }
        }
    }

    /** Renders all collected metrics in Prometheus text format. */
    public static String metrics() {
        StringBuilder sb = new StringBuilder();
        String last = "";
        for (Map.Entry<String, LongAdder> e : new TreeMap<>(METRICS).entrySet()) {
            String name = e.getKey().substring(0, e.getKey().indexOf('{'));
            String family = name.replaceAll("_(bucket|count|sum)$", "");
            if (!family.equals(last)) {
                sb.append("# TYPE ").append(family).append(family.equals(name) ? " counter\n" : " histogram\n");
                last = family;
            }
            sb.append(e.getKey()).append(' ').append(e.getValue().sum()).append('\n');
        }
        return sb.toString();
    }

    static void register() {
        Plugin.register(new Plugin.Def("http-log", 12).fields(str("http_endpoint").req().secret(), str("method").def("POST").oneOf("POST", "PUT", "PATCH"),
            str("content_type").def("application/json"), num("timeout").def(10000), num("keepalive").def(60000), Field.map("headers", new Field(null, STRING)),
            Field.record("queue", integer("max_batch_size").def(1).between(1, 1000000), num("max_coalescing_delay").def(1),
                integer("max_entries").def(10000).between(1, 1000000), num("max_retry_time").def(60)).req())
            .validate(m -> {
                try {
                    if (URI.create(String.valueOf(m.get("http_endpoint"))).getHost() == null) throw new IllegalArgumentException();
                    return null;
                } catch (RuntimeException e) {
                    return U.obj("http_endpoint", "missing host in url");
                }
            })
            .factory((e, cfg) -> new HttpLog(cfg)));
        Plugin.register(new Plugin.Def("file-log", 9).fields(str("path").req(), bool("reopen", false))
            .factory((e, cfg) -> new FileLog(cfg.str("path"), cfg.bool("reopen"))));
        Plugin.register(new Plugin.Def("prometheus", 13).fields(bool("per_consumer", false), bool("status_code_metrics", false), bool("latency_metrics", false),
            bool("bandwidth_metrics", false), bool("upstream_health_metrics", false))
            .factory((e, cfg) -> new Prometheus(cfg.bool("per_consumer"), cfg.bool("status_code_metrics"), cfg.bool("latency_metrics"), cfg.bool("bandwidth_metrics"))));
    }
}
