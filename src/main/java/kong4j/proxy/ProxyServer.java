package kong4j.proxy;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509ExtendedKeyManager;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpsExchange;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Exit;
import kong4j.plugin.Plugin;
import kong4j.plugins.TrafficPlugins;
import kong4j.proxy.Snapshot.Inst;
import kong4j.proxy.Snapshot.PluginSet;
import kong4j.schema.Entities;
import kong4j.store.Db;
import kong4j.util.Hdr;
import kong4j.util.Http;
import kong4j.util.Json;
import kong4j.util.Pem;
import kong4j.util.U;

/** The data plane: matches requests to routes, runs plugins and forwards traffic to upstream services. */
public final class ProxyServer implements HttpHandler {
    /** Data plane settings. */
    public static final class Options {
        public String serverToken = "kong4j";
        public List<TrafficPlugins.Net> trustedIps = List.of();
        public String realIpHeader = "X-Real-IP";
        public Pem.Pair defaultCert;
        public boolean latencyHeaders = true;
    }

    private static final Logger LOG = Logger.getLogger("kong4j.proxy");
    private static final Set<String> HOP = Set.of("connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
        "transfer-encoding", "upgrade", "content-length", "expect", "host");

    private final Db db;
    private final Options opts;
    private volatile Snapshot snap;
    public final LongAdder requests = new LongAdder();
    public final LongAdder active = new LongAdder();

    public ProxyServer(Db db, Options opts) {
        Clients.init();
        this.db = db;
        this.opts = opts;
        rebuild();
        db.subscribe(this::rebuild);
    }

    public static String reason(int status) {
        return switch (status) {
            case 200 -> "OK"; case 201 -> "Created"; case 204 -> "No Content"; case 301 -> "Moved Permanently"; case 302 -> "Found";
            case 400 -> "Bad Request"; case 401 -> "Unauthorized"; case 403 -> "Forbidden"; case 404 -> "Not Found"; case 405 -> "Method Not Allowed";
            case 409 -> "Conflict"; case 410 -> "Gone"; case 418 -> "I'm a teapot"; case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error"; case 502 -> "Bad Gateway"; case 503 -> "Service Unavailable"; case 504 -> "Gateway Timeout";
            default -> "Status " + status;
        };
    }

    // ---------------------------------------------------------------- snapshot

    /** Compiles a new snapshot from the datastore and swaps it in. */
    public synchronized void rebuild() {
        Snapshot prev = snap, s = new Snapshot();
        for (String kind : Entities.order()) s.lists.put(kind, db.list(kind));

        Map<String, List<Map<String, Object>>> targetsOf = new HashMap<>();
        for (Map<String, Object> t : s.lists.get("targets")) targetsOf.computeIfAbsent(U.refId(t.get("upstream")), k -> new ArrayList<>()).add(t);
        for (Map<String, Object> up : s.lists.get("upstreams")) {
            String id = U.id(up);
            List<Map<String, Object>> ts = targetsOf.getOrDefault(id, List.of());
            Balancer old = prev == null ? null : prev.balancers.get(id);
            Balancer b = null;
            // Entities are immutable, so identity tells whether anything changed.
            if (old != null && old.upstream == up && old.signature.size() == ts.size()) {
                b = old;
                for (int i = 0; i < ts.size(); i++) if (old.signature.get(i) != ts.get(i)) b = null;
            }
            if (b == null) {
                b = new Balancer(up, ts, new ArrayList<>(ts));
                if (old != null) { // carry health state over for targets that still exist
                    for (Balancer.Target nt : b.targets) for (Balancer.Target ot : old.targets) if (ot.addr.equals(nt.addr)) nt.healthy.set(ot.healthy.get());
                }
            }
            s.balancers.put(id, b);
            s.balancersByName.put(b.name, b);
        }
        if (prev != null) prev.balancers.forEach((id, old) -> { if (s.balancers.get(id) != old) old.close(); });

        // TLS certificates by SNI.
        for (Map<String, Object> c : s.lists.get("certificates")) {
            String id = U.id(c);
            Snapshot.CertEntry ce = prev == null ? null : prev.certsById.get(id);
            if (ce == null || ce.entity() != c) {
                try {
                    ce = new Snapshot.CertEntry(c, Pem.keyPair(U.strOr(c.get("cert"), ""), U.strOr(c.get("key"), "")));
                } catch (Exception e) {
                    continue;
                }
            }
            s.certsById.put(id, ce);
        }
        for (Map<String, Object> sni : s.lists.get("snis")) {
            Snapshot.CertEntry ce = s.certsById.get(U.refId(sni.get("certificate")));
            if (ce == null) continue;
            String name = U.strOr(sni.get("name"), "").toLowerCase();
            if (name.startsWith("*.")) s.wildcardCerts.put(name.substring(1), ce);
            else if (name.endsWith(".*")) s.wildcardCerts.put(name.substring(0, name.length() - 1), ce);
            else s.certsBySni.put(name, ce);
        }

        for (Map<String, Object> e : s.lists.get("services")) {
            Service svc = new Service();
            svc.entity = e;
            svc.id = U.id(e);
            svc.host = U.strOr(e.get("host"), "");
            svc.path = U.strOr(e.get("path"), "");
            svc.retries = U.intOr(e.get("retries"), 5);
            svc.enabled = U.bool(e.get("enabled"));
            svc.readTimeoutMs = U.intOr(e.get("read_timeout"), 60000);
            int port = U.intOr(e.get("port"), 80);
            String proto = U.strOr(e.get("protocol"), "http");
            svc.scheme = proto.equals("https") || proto.equals("grpcs") || proto.equals("wss") || proto.equals("tls") ? "https" : "http";
            svc.hostPort = (svc.host.contains(":") ? "[" + svc.host + "]" : svc.host) + ":" + port;
            boolean standard = (svc.scheme.equals("http") && port == 80) || (svc.scheme.equals("https") && port == 443);
            svc.hostHeader = standard ? svc.host : svc.hostPort;
            svc.balancer = s.balancersByName.get(svc.host);
            String certId = U.refId(e.get("client_certificate"));
            Snapshot.CertEntry cc = certId.isEmpty() ? null : s.certsById.get(certId);
            svc.client = Clients.shared(U.intOr(e.get("connect_timeout"), 60000), U.bool(e.get("tls_verify")), certId, cc == null ? null : cc.pair());
            s.services.put(svc.id, svc);
        }

        s.matchers = Matcher.build(s.lists.get("routes"), s.services);
        s.cacheable = true;
        for (Matcher m : s.matchers) if (!m.headers.isEmpty() || m.snis != null) s.cacheable = false;

        Map<String, PluginSet> sets = new HashMap<>();
        for (Map<String, Object> p : s.lists.get("plugins")) {
            if (!U.bool(p.get("enabled"))) continue;
            Plugin.Def def = Plugin.get(U.strOr(p.get("name"), ""));
            if (def == null) continue;
            String id = U.id(p);
            Inst in = prev == null ? null : prev.insts.get(id);
            if (in == null || in.entity != p) {
                in = new Inst();
                in.entity = p;
                try {
                    in.handler = def.factory.create(p, new Cfg(U.map(p.get("config"))));
                } catch (Exception e) {
                    LOG.log(Level.SEVERE, "plugin " + def.name + " (" + id + ") could not be loaded: " + e.getMessage());
                    continue;
                }
                in.access = in.handler instanceof Plugin.Accesser a ? a : null;
                in.headerFilter = in.handler instanceof Plugin.HeaderFilter f ? f : null;
                in.bodyFilter = in.handler instanceof Plugin.BodyFilter f ? f : null;
                in.logger = in.handler instanceof Plugin.Logger l ? l : null;
            }
            s.insts.put(id, in);
            PluginSet set = sets.computeIfAbsent(def.name, k -> {
                PluginSet ps = new PluginSet();
                ps.def = def;
                return ps;
            });
            String route = U.refId(p.get("route")), svc = U.refId(p.get("service")), consumer = U.refId(p.get("consumer"));
            if (route.isEmpty() && svc.isEmpty() && consumer.isEmpty()) {
                set.global = in;
                continue;
            }
            if (set.scoped == null) set.scoped = new HashMap<>();
            set.scoped.put(new Snapshot.Scope(route.isEmpty() ? null : route, svc.isEmpty() ? null : svc, consumer.isEmpty() ? null : consumer), in);
            set.anyRoute |= !route.isEmpty();
            set.anyService |= !svc.isEmpty();
            set.anyConsumer |= !consumer.isEmpty();
        }
        s.plugins.addAll(sets.values());
        s.sortPlugins();
        if (prev != null) {
            prev.insts.forEach((id, old) -> {
                if (s.insts.get(id) != old && old.handler instanceof Plugin.Closer c) c.close();
            });
        }
        snap = s;
    }

    /** The live balancer of an upstream. */
    public Balancer upstream(String id) { return snap.balancers.get(id); }

    // ---------------------------------------------------------------- TLS

    /** An SSLContext that picks the certificate by SNI from the current configuration. */
    public SSLContext sslContext() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(new KeyManager[] {new SniKeyManager()}, null, null);
        return ctx;
    }

    private Pem.Pair certFor(String alias) {
        Snapshot.CertEntry ce = snap.certsById.get(alias);
        return ce != null ? ce.pair() : opts.defaultCert;
    }

    private final class SniKeyManager extends X509ExtendedKeyManager {
        @Override
        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
            Snapshot s = snap;
            String name = null;
            if (engine.getHandshakeSession() instanceof ExtendedSSLSession es) {
                for (SNIServerName n : es.getRequestedServerNames()) if (n instanceof SNIHostName h) name = h.getAsciiName().toLowerCase();
            }
            Snapshot.CertEntry ce = null;
            if (name != null) {
                ce = s.certsBySni.get(name);
                if (ce == null && !s.wildcardCerts.isEmpty()) {
                    int dot = name.indexOf('.'), last = name.lastIndexOf('.');
                    if (dot > 0) ce = s.wildcardCerts.get(name.substring(dot));
                    if (ce == null && last > 0) ce = s.wildcardCerts.get(name.substring(0, last + 1));
                }
            }
            String alias = ce != null ? U.id(ce.entity()) : "default";
            Pem.Pair pair = ce != null ? ce.pair() : opts.defaultCert;
            if (pair == null) return null;
            String alg = pair.key().getAlgorithm();
            return keyType.equals(alg) || (keyType.equals("RSASSA-PSS") && alg.equals("RSA")) ? alias : null;
        }

        @Override public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) { return null; }
        @Override public String[] getServerAliases(String keyType, Principal[] issuers) { return new String[] {"default"}; }
        @Override public String[] getClientAliases(String keyType, Principal[] issuers) { return null; }
        @Override public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) { return null; }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            Pem.Pair p = certFor(alias);
            return p == null ? null : p.chain();
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            Pem.Pair p = certFor(alias);
            return p == null ? null : p.key();
        }
    }

    // ---------------------------------------------------------------- requests

    private static String requestId() {
        ThreadLocalRandom r = ThreadLocalRandom.current();
        return String.format("%016x%016x", r.nextLong(), r.nextLong());
    }

    private boolean trusted(String ip) {
        if (opts.trustedIps.isEmpty()) return false;
        try {
            byte[] addr = java.net.InetAddress.getByName(ip).getAddress();
            for (TrafficPlugins.Net n : opts.trustedIps) if (n.contains(addr)) return true;
        } catch (Exception ignored) {
            // not an address
        }
        return false;
    }

    static String upstreamPath(String base, String reqPath, int matched, boolean strip) {
        String rest = reqPath;
        if (strip && matched > 0) {
            rest = reqPath.substring(matched);
            if (rest.isEmpty() && matched > 1 && reqPath.charAt(matched - 1) == '/') rest = "/";
            if (!rest.isEmpty() && rest.charAt(0) != '/') rest = "/" + rest;
        }
        if (base.isEmpty() || base.equals("/")) return rest.isEmpty() ? "/" : rest;
        if (base.endsWith("/") && rest.startsWith("/")) return base + rest.substring(1);
        return base + rest;
    }

    @Override
    public void handle(HttpExchange ex) {
        active.increment();
        try {
            serve(ex);
        } catch (Throwable t) {
            LOG.log(Level.FINE, "request failed", t);
        } finally {
            active.decrement();
            ex.close();
        }
    }

    private void gatewayError(HttpExchange ex, Ctx c, int status, String msg, Hdr extra) throws IOException {
        Hdr h = extra == null ? new Hdr() : extra;
        h.set("Server", opts.serverToken);
        h.set("X-Kong-Request-Id", c.requestId);
        c.status = status;
        c.bytesSent = Http.json(ex, status, h, U.obj("message", msg, "request_id", c.requestId));
    }

    private void serve(HttpExchange ex) throws IOException {
        requests.increment();
        Snapshot s = snap;
        Ctx c = new Ctx();
        c.startNanos = System.nanoTime();
        c.startMillis = System.currentTimeMillis();
        c.requestId = requestId();
        c.method = ex.getRequestMethod();
        URI uri = ex.getRequestURI();
        c.path = uri.getPath() == null || uri.getPath().isEmpty() ? "/" : uri.getPath();
        c.rawQuery = uri.getRawQuery();
        c.headers = Http.requestHeaders(ex);
        c.host = c.headers.val("Host");
        c.body = ex.getRequestBody();
        String cl = c.headers.get("Content-Length");
        c.contentLength = cl != null ? parseLong(cl) : c.headers.has("Transfer-Encoding") ? -1 : 0;
        c.scheme = Http.scheme(ex);
        c.data = s;
        if (ex instanceof HttpsExchange hx) {
            SSLSession ss = hx.getSSLSession();
            if (ss instanceof ExtendedSSLSession es) for (SNIServerName n : es.getRequestedServerNames()) if (n instanceof SNIHostName h) c.sni = h.getAsciiName();
        }
        String peer = ex.getRemoteAddress().getAddress().getHostAddress();
        c.clientIp = peer;
        boolean trustedPeer = trusted(peer);
        if (trustedPeer) {
            String p = c.headers.val("X-Forwarded-Proto");
            if (p.equals("https") || p.equals("http")) c.scheme = p;
            String real = c.headers.val(opts.realIpHeader);
            if (!real.isEmpty()) c.clientIp = real.split(",")[0].trim();
        }

        Snapshot.Hit hit = s.find(c);
        Matcher m = hit.m();
        if (m == null || (c.scheme.equals("https") && !m.tls)) {
            gatewayError(ex, c, 404, "no Route matched with those values", null);
            return;
        }
        if (c.scheme.equals("http") && !m.plainHttp) {
            Hdr h = new Hdr();
            if (m.redirectCode != 426) h.set("Location", "https://" + c.host + c.requestUri());
            else h.set("Upgrade", "TLS/1.2, HTTP/1.1");
            gatewayError(ex, c, m.redirectCode, "Please use HTTPS protocol", h);
            return;
        }
        String originalPath = c.path, originalHost = c.host;
        c.route = m.route;
        c.matchedPath = c.path.substring(0, hit.n());
        String svcId = null;
        if (m.svc != null) {
            c.service = m.svc.entity;
            svcId = m.svc.id;
            c.upstreamPath = upstreamPath(m.svc.path, c.path, hit.n(), m.stripPath);
        }

        List<Inst> used = new ArrayList<>(s.plugins.size());
        for (int i = 0; i < s.plugins.size(); i++) {
            String consumer = c.consumer == null ? null : U.id(c.consumer);
            Inst in = s.plugins.get(i).pick(m.routeId, svcId, consumer);
            if (in == null) continue;
            used.add(in);
            if (in.access == null) continue;
            try {
                in.access.access(c);
            } catch (Exception e) {
                LOG.log(Level.WARNING, "plugin " + s.plugins.get(i).def.name + " failed: " + e);
                c.exit(500, "An unexpected error occurred");
            }
            if (c.exit != null) {
                for (int k = i + 1; k < s.plugins.size(); k++) {
                    Inst rest = s.plugins.get(k).pick(m.routeId, svcId, consumer);
                    if (rest != null) used.add(rest);
                }
                break;
            }
        }
        try {
            if (c.exit == null && m.svc == null) c.exit(503, U.obj("message", "no Service found with those values", "request_id", c.requestId));
            if (c.exit != null) {
                writeExit(ex, c, used);
            } else {
                c.proxyLatencyMs = (System.nanoTime() - c.startNanos) / 1_000_000;
                forward(ex, c, m, used, originalPath, originalHost, peer, trustedPeer);
            }
        } finally {
            for (Inst in : used) {
                if (in.logger == null) continue;
                try {
                    in.logger.log(c);
                } catch (RuntimeException e) {
                    LOG.log(Level.FINE, "log plugin failed", e);
                }
            }
        }
    }

    private static long parseLong(String s) {
        try {
            return Long.parseLong(s.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private void writeExit(HttpExchange ex, Ctx c, List<Inst> used) throws IOException {
        Exit e = c.exit;
        Hdr h = e.headers;
        h.set("Server", opts.serverToken);
        h.set("X-Kong-Request-Id", c.requestId);
        if (opts.latencyHeaders) h.set("X-Kong-Response-Latency", Long.toString((System.nanoTime() - c.startNanos) / 1_000_000));
        byte[] body = null;
        if (e.body instanceof byte[] b) {
            body = b;
            if (e.contentType != null) h.set("Content-Type", e.contentType);
        } else if (e.body instanceof String msg) {
            body = Json.write(U.obj("message", msg)).getBytes(StandardCharsets.UTF_8);
            h.set("Content-Type", "application/json; charset=utf-8");
        } else if (e.body != null) {
            body = Json.write(e.body).getBytes(StandardCharsets.UTF_8);
            h.set("Content-Type", "application/json; charset=utf-8");
        }
        for (Inst in : used) if (in.headerFilter != null) in.headerFilter.headerFilter(c, h, e.status);
        h.addAll(c.responseHeaders);
        c.status = e.status;
        c.bytesSent = Http.send(ex, e.status, h, body);
    }

    private static boolean tooLarge(Throwable t) {
        for (; t != null; t = t.getCause()) if ("request body too large".equals(t.getMessage())) return true;
        return false;
    }

    private void forward(HttpExchange ex, Ctx c, Matcher m, List<Inst> used, String originalPath, String originalHost, String peer, boolean trustedPeer) throws IOException {
        Service svc = m.svc;
        // Headers for the upstream request.
        Hdr out = new Hdr();
        c.headers.entries().forEach((k, v) -> { if (!HOP.contains(k.toLowerCase())) out.setAll(k, v); });
        String prior = c.headers.val("X-Forwarded-For");
        out.set("X-Forwarded-For", trustedPeer && !prior.isEmpty() ? prior + ", " + peer : peer);
        String[] hp = Snapshot.splitHostPort(originalHost);
        out.set("X-Forwarded-Proto", c.scheme);
        out.set("X-Forwarded-Host", hp[0]);
        out.set("X-Forwarded-Port", hp[1].isEmpty() ? (c.scheme.equals("https") ? "443" : "80") : hp[1]);
        out.set("X-Forwarded-Path", originalPath);
        if (m.stripPath && !c.matchedPath.isEmpty()) out.set("X-Forwarded-Prefix", c.matchedPath);
        out.set("X-Real-IP", c.clientIp);
        out.set("X-Kong-Request-Id", c.requestId);
        if (!out.has("User-Agent")) out.set("User-Agent", "");

        boolean hasBody = c.contentLength != 0;
        List<Balancer.Target> tried = new ArrayList<>(2);
        Exception last = null;
        HttpResponse<InputStream> resp = null;
        Balancer.Target tg = null;
        Balancer b = svc.balancer;
        for (int attempt = 0; attempt <= svc.retries; attempt++) {
            String hostPort = svc.hostPort, host = m.preserveHost ? originalHost : svc.hostHeader;
            tg = null;
            if (b != null) {
                tg = b.pick(c, tried);
                if (tg == null) {
                    if (last == null) {
                        c.exit(503, U.obj("message", "failure to get a peer from the ring-balancer", "request_id", c.requestId));
                        writeExit(ex, c, used);
                        return;
                    }
                    break;
                }
                tried.add(tg);
                hostPort = tg.addr;
                if (!m.preserveHost) {
                    if (!b.hostHeader.isEmpty()) host = b.hostHeader;
                    else if (!tg.host.matches("[0-9.]+|.*:.*")) host = tg.addr;
                }
                tg.inflight.incrementAndGet();
            }
            c.tries++;
            long t0 = System.nanoTime();
            try {
                URI target = new URI(svc.scheme, hostPort, c.upstreamPath, null, null);
                String url = target.toASCIIString() + (c.rawQuery == null ? "" : "?" + c.rawQuery);
                HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMillis(svc.readTimeoutMs));
                HttpRequest.BodyPublisher pub = HttpRequest.BodyPublishers.noBody();
                if (hasBody) {
                    InputStream body = c.body;
                    pub = HttpRequest.BodyPublishers.ofInputStream(() -> body);
                    if (c.contentLength > 0) pub = HttpRequest.BodyPublishers.fromPublisher(pub, c.contentLength);
                }
                rb.method(c.method, pub);
                out.entries().forEach((k, vs) -> {
                    for (String v : vs) {
                        try {
                            rb.header(k, v);
                        } catch (IllegalArgumentException skip) {
                            // a header the JDK client refuses to send
                        }
                    }
                });
                if (!host.isEmpty()) rb.header("Host", host);
                resp = svc.client.send(rb.build(), HttpResponse.BodyHandlers.ofInputStream());
                c.upstreamLatencyMs = (System.nanoTime() - t0) / 1_000_000;
                c.upstreamAddr = hostPort;
                if (tg != null) {
                    tg.observe(c.upstreamLatencyMs);
                    if (b.passiveOn) {
                        String kind = b.passive.classify(resp.statusCode());
                        if (kind != null) tg.report(b.passive, kind);
                    }
                }
                break;
            } catch (Exception e) {
                last = e;
                if (tg != null) {
                    tg.inflight.decrementAndGet();
                    if (b.passiveOn) tg.report(b.passive, e instanceof HttpTimeoutException ? "timeout" : "tcp");
                }
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                    break;
                }
                // A failed connect never touched the request body, so any request
                // can be retried; after that only bodyless idempotent ones are safe.
                boolean dial = e instanceof ConnectException || e instanceof HttpConnectTimeoutException;
                boolean idempotent = !hasBody && Set.of("GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE").contains(c.method);
                if (!dial && !idempotent) break;
            }
        }
        if (resp == null) {
            int status = 502;
            String msg = "An invalid response was received from the upstream server";
            if (tooLarge(last)) {
                status = 413;
                msg = "Request size limit exceeded";
            } else if (last instanceof HttpTimeoutException) {
                status = 504;
                msg = "The upstream server is timing out";
            }
            if (status != 413) LOG.log(Level.WARNING, "upstream request failed: " + last + " (service " + svc.id + ", request " + c.requestId + ")");
            c.exit(status, U.obj("message", msg, "request_id", c.requestId));
            writeExit(ex, c, used);
            return;
        }

        Balancer.Target served = tg;
        try (InputStream upstreamBody = resp.body()) {
            Plugin.Upstream up = new Plugin.Upstream();
            up.status = resp.statusCode();
            up.headers = new Hdr();
            Hdr uh = up.headers;
            resp.headers().map().forEach((k, v) -> {
                if (k.startsWith(":")) return;
                String lk = k.toLowerCase();
                if (lk.equals("content-length")) up.length = parseLong(v.get(0));
                if (!HOP.contains(lk)) uh.setAll(k, v);
            });
            up.body = upstreamBody;
            c.upstreamStatus = up.status;
            uh.add("Via", "1.1 " + opts.serverToken);
            uh.set("X-Kong-Request-Id", c.requestId);
            if (opts.latencyHeaders) {
                uh.set("X-Kong-Upstream-Latency", Long.toString(c.upstreamLatencyMs));
                uh.set("X-Kong-Proxy-Latency", Long.toString(c.proxyLatencyMs));
            }
            for (Inst in : used) {
                if (in.bodyFilter == null) continue;
                try {
                    in.bodyFilter.bodyFilter(c, up);
                } catch (Exception e) {
                    LOG.log(Level.WARNING, "body filter failed: " + e);
                }
            }
            for (Inst in : used) if (in.headerFilter != null) in.headerFilter.headerFilter(c, uh, up.status);
            uh.addAll(c.responseHeaders);
            uh.entries().forEach((k, v) -> ex.getResponseHeaders().put(k, new ArrayList<>(v)));
            c.status = up.status;
            boolean noBody = c.method.equals("HEAD") || up.status == 204 || up.status == 304 || up.status < 200 || up.length == 0;
            if (noBody) {
                ex.sendResponseHeaders(up.status, -1);
            } else {
                ex.sendResponseHeaders(up.status, up.length > 0 ? up.length : 0);
                try (OutputStream os = ex.getResponseBody()) {
                    byte[] buf = new byte[16 << 10];
                    int n;
                    while ((n = up.body.read(buf)) >= 0) {
                        os.write(buf, 0, n);
                        c.bytesSent += n;
                        if (up.length < 0) os.flush(); // streaming responses (SSE and the like)
                    }
                }
            }
        } finally {
            if (served != null) served.inflight.decrementAndGet();
        }
    }
}
