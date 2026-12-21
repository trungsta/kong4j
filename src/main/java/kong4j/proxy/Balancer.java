package kong4j.proxy;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import kong4j.plugin.Ctx;
import kong4j.util.U;

/** Distributes requests over the targets of one upstream. */
public final class Balancer {
    static final class Target {
        final Map<String, Object> entity;
        final String id, addr, host;
        final int weight;
        final AtomicBoolean healthy = new AtomicBoolean(true);
        final AtomicLong inflight = new AtomicLong();
        final AtomicInteger successes = new AtomicInteger(), httpFailures = new AtomicInteger(), tcpFailures = new AtomicInteger(), timeouts = new AtomicInteger();
        volatile double ewma;

        Target(Map<String, Object> e) {
            entity = e;
            id = U.id(e);
            addr = U.strOr(e.get("target"), "");
            int i = addr.lastIndexOf(':');
            host = i > 0 ? addr.substring(0, i) : addr;
            weight = U.intOr(e.get("weight"), 100);
        }

        void setHealthy(boolean h) {
            healthy.set(h);
            successes.set(0);
            httpFailures.set(0);
            tcpFailures.set(0);
            timeouts.set(0);
        }

        void observe(long millis) { ewma = ewma == 0 ? millis : ewma * 0.8 + millis * 0.2; }

        void report(Thresholds th, String kind) {
            switch (kind) {
                case "success" -> {
                    if (th.successes > 0 && successes.incrementAndGet() >= th.successes && !healthy.get()) {
                        setHealthy(true);
                    } else if (healthy.get()) {
                        httpFailures.set(0);
                        tcpFailures.set(0);
                        timeouts.set(0);
                    }
                }
                case "http" -> { if (th.httpFailures > 0 && httpFailures.incrementAndGet() >= th.httpFailures && healthy.get()) setHealthy(false); }
                case "tcp" -> { if (th.tcpFailures > 0 && tcpFailures.incrementAndGet() >= th.tcpFailures && healthy.get()) setHealthy(false); }
                case "timeout" -> { if (th.timeouts > 0 && timeouts.incrementAndGet() >= th.timeouts && healthy.get()) setHealthy(false); }
                default -> { }
            }
        }
    }

    record Thresholds(int successes, int httpFailures, int tcpFailures, int timeouts, Set<Integer> healthyStatus, Set<Integer> unhealthyStatus) {
        static Thresholds of(Map<String, Object> healthy, Map<String, Object> unhealthy) {
            return new Thresholds(U.intOr(healthy.get("successes"), 0), U.intOr(unhealthy.get("http_failures"), 0), U.intOr(unhealthy.get("tcp_failures"), 0),
                U.intOr(unhealthy.get("timeouts"), 0), ints(healthy.get("http_statuses")), ints(unhealthy.get("http_statuses")));
        }

        private static Set<Integer> ints(Object v) {
            Set<Integer> s = new HashSet<>();
            if (v instanceof List<?> l) for (Object x : l) if (x instanceof Number n) s.add(n.intValue());
            return s;
        }

        String classify(int status) {
            if (unhealthyStatus.contains(status)) return "http";
            if (healthyStatus.contains(status)) return "success";
            return null;
        }
    }

    private record RingPoint(int hash, int idx) {}

    final Map<String, Object> upstream;
    final List<Object> signature;
    final String name, hostHeader;
    String algorithm;
    final List<Target> targets = new ArrayList<>();
    private int[] wheel = new int[0];
    private final List<RingPoint> ring = new ArrayList<>();
    private final AtomicLong counter = new AtomicLong();
    private final String[] hashOn, hashFallback;
    final Thresholds passive, active;
    final boolean passiveOn;
    boolean activeOn;
    private volatile boolean stopped;

    private static int gcd(int a, int b) { return b == 0 ? a : gcd(b, a % b); }

    static int hash(String s) {
        int x = s.hashCode();
        x ^= x >>> 16;
        x *= 0x85ebca6b;
        x ^= x >>> 13;
        x *= 0xc2b2ae35;
        x ^= x >>> 16;
        return x;
    }

    Balancer(Map<String, Object> up, List<Map<String, Object>> targetEntities, List<Object> signature) {
        this.upstream = up;
        this.signature = signature;
        name = U.strOr(up.get("name"), "");
        hostHeader = U.strOr(up.get("host_header"), "");
        String on = U.strOr(up.get("hash_on"), "none"), fb = U.strOr(up.get("hash_fallback"), "none");
        hashOn = new String[] {on, U.strOr(up.get("hash_on_" + on), "")};
        hashFallback = new String[] {fb, U.strOr(up.get(fb.equals("cookie") ? "hash_on_cookie" : "hash_fallback_" + fb), "")};
        String alg = U.strOr(up.get("algorithm"), "round-robin");
        // Kong picks consistent hashing whenever hash_on is set.
        algorithm = alg.equals("round-robin") && !on.equals("none") ? "consistent-hashing" : alg;
        for (Map<String, Object> t : targetEntities) if (U.intOr(t.get("weight"), 100) > 0) targets.add(new Target(t));

        if (!targets.isEmpty()) {
            int g = 0, total = 0;
            for (Target t : targets) g = gcd(g, t.weight);
            int[] w = new int[targets.size()];
            for (int i = 0; i < w.length; i++) total += w[i] = targets.get(i).weight / g;
            while (total > 4096) { // keep the wheel small; the precision loss is negligible
                total = 0;
                for (int i = 0; i < w.length; i++) total += w[i] = (w[i] + 1) / 2;
            }
            // Smooth weighted round-robin.
            wheel = new int[total];
            int[] cur = new int[w.length];
            for (int n = 0; n < total; n++) {
                int best = 0;
                for (int i = 0; i < w.length; i++) {
                    cur[i] += w[i];
                    if (cur[i] > cur[best]) best = i;
                }
                cur[best] -= total;
                wheel[n] = best;
            }
            for (int i = 0; i < w.length; i++) {
                int points = Math.min(160 * w[i], 4000);
                for (int p = 0; p < points; p++) ring.add(new RingPoint(hash(targets.get(i).addr + "#" + p), i));
            }
            ring.sort(Comparator.comparingInt(RingPoint::hash));
        }

        Map<String, Object> act = U.rec(up, "healthchecks", "active"), pas = U.rec(up, "healthchecks", "passive");
        active = Thresholds.of(U.rec(act, "healthy"), U.rec(act, "unhealthy"));
        passive = Thresholds.of(U.rec(pas, "healthy"), U.rec(pas, "unhealthy"));
        passiveOn = passive.httpFailures > 0 || passive.tcpFailures > 0 || passive.timeouts > 0;
        double hi = U.dblOr(U.rec(act, "healthy").get("interval"), 0), ui = U.dblOr(U.rec(act, "unhealthy").get("interval"), 0);
        if (hi > 0 || ui > 0) {
            activeOn = true;
            if (hi > 0) Thread.ofVirtual().name("kong4j-healthcheck").start(() -> probeLoop(act, hi, true));
            if (ui > 0) Thread.ofVirtual().name("kong4j-healthcheck").start(() -> probeLoop(act, ui, false));
        }
    }

    void close() { stopped = true; }

    private String hashKey(Ctx c, String[] spec) {
        return switch (spec[0]) {
            case "consumer" -> c.consumer != null ? U.id(c.consumer) : "";
            case "ip" -> c.clientIp;
            case "header" -> c.headers.val(spec[1]);
            case "cookie" -> { String v = c.cookie(spec[1]); yield v == null ? "" : v; }
            case "path" -> c.path;
            case "query_arg" -> { String v = c.queryParam(spec[1]); yield v == null ? "" : v; }
            default -> "";
        };
    }

    /** Selects a healthy target that has not been tried yet for this request, or null. */
    Target pick(Ctx c, List<Target> skip) {
        if (targets.isEmpty()) return null;
        switch (algorithm) {
            case "consistent-hashing": {
                String key = hashKey(c, hashOn);
                if (key.isEmpty()) key = hashKey(c, hashFallback);
                if (!key.isEmpty() && !ring.isEmpty()) {
                    int h = hash(key), lo = 0, hi = ring.size();
                    while (lo < hi) {
                        int mid = (lo + hi) >>> 1;
                        if (ring.get(mid).hash < h) lo = mid + 1;
                        else hi = mid;
                    }
                    for (int k = 0; k < ring.size(); k++) {
                        Target t = targets.get(ring.get((lo + k) % ring.size()).idx);
                        if (t.healthy.get() && !skip.contains(t)) return t;
                    }
                    return null;
                }
                break;
            }
            case "least-connections":
            case "latency": {
                Target best = null;
                double bestScore = Double.MAX_VALUE;
                for (Target t : targets) {
                    if (!t.healthy.get() || skip.contains(t)) continue;
                    double score = algorithm.equals("latency") ? t.ewma * (t.inflight.get() + 1) : (t.inflight.get() + 1) / (double) t.weight;
                    if (score < bestScore) {
                        best = t;
                        bestScore = score;
                    }
                }
                return best;
            }
            default:
        }
        long start = counter.getAndIncrement();
        for (int k = 0; k < wheel.length; k++) {
            Target t = targets.get(wheel[(int) ((start + k) % wheel.length)]);
            if (t.healthy.get() && !skip.contains(t)) return t;
        }
        return null;
    }

    private void probeLoop(Map<String, Object> act, double everySeconds, boolean wantHealthy) {
        long timeoutMs = Math.max(1, (long) (U.dblOr(act.get("timeout"), 1) * 1000));
        String type = U.strOr(act.get("type"), "http");
        HttpClient client = type.equals("tcp") ? null : Clients.build((int) timeoutMs, U.bool(act.get("https_verify_certificate")), null);
        Semaphore sem = new Semaphore(Math.max(1, U.intOr(act.get("concurrency"), 10)));
        while (!stopped) {
            try {
                Thread.sleep((long) (everySeconds * 1000));
            } catch (InterruptedException e) {
                return;
            }
            for (Target t : targets) {
                if (stopped) return;
                if (t.healthy.get() != wantHealthy || !sem.tryAcquire()) continue;
                Thread.ofVirtual().start(() -> {
                    try {
                        probe(t, act, type, client, timeoutMs);
                    } finally {
                        sem.release();
                    }
                });
            }
        }
    }

    private void probe(Target t, Map<String, Object> act, String type, HttpClient client, long timeoutMs) {
        try {
            if (type.equals("tcp")) {
                int i = t.addr.lastIndexOf(':');
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(t.host, Integer.parseInt(t.addr.substring(i + 1))), (int) timeoutMs);
                }
                t.report(active, "success");
                return;
            }
            String scheme = type.equals("https") || type.equals("grpcs") ? "https" : "http";
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(scheme + "://" + t.addr + U.strOr(act.get("http_path"), "/"))).timeout(Duration.ofMillis(timeoutMs)).GET();
            if (!hostHeader.isEmpty()) b.header("Host", hostHeader);
            Map<String, Object> hs = U.map(act.get("headers"));
            if (hs != null) hs.forEach((k, vs) -> { for (String v : U.strings(vs)) b.header(k, v); });
            HttpResponse<Void> r = client.send(b.build(), HttpResponse.BodyHandlers.discarding());
            String kind = active.classify(r.statusCode());
            if (kind != null) t.report(active, kind);
        } catch (HttpTimeoutException | java.net.SocketTimeoutException e) {
            t.report(active, "timeout");
        } catch (Exception e) {
            t.report(active, "tcp");
        }
    }

    /** Target id to HEALTHY, UNHEALTHY or HEALTHCHECKS_OFF, for the Admin API. */
    public Map<String, String> health() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Target t : targets) {
            out.put(t.id, !t.healthy.get() ? "UNHEALTHY" : activeOn || passiveOn ? "HEALTHY" : "HEALTHCHECKS_OFF");
        }
        return out;
    }

    /** Manually marks a target up or down. */
    public boolean setHealth(String targetId, boolean healthy) {
        for (Target t : targets) {
            if (t.id.equals(targetId)) {
                t.setHealthy(healthy);
                return true;
            }
        }
        return false;
    }
}
