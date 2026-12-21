package kong4j.test;

import java.io.IOException;
import java.io.InputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import kong4j.admin.AdminServer;
import kong4j.admin.Auth;
import kong4j.dao.Dao;
import kong4j.plugin.Plugin;
import kong4j.plugins.Plugins;
import kong4j.proxy.ProxyServer;
import kong4j.store.Backend;
import kong4j.store.Db;
import kong4j.store.FileBackend;
import kong4j.util.Http;
import kong4j.util.Json;
import kong4j.util.Pem;
import kong4j.util.U;

/** A tiny test toolkit: assertions, an HTTP client and a complete in-process gateway. */
final class T {
    private T() {}

    static void expect(String what, Object got, Object want) {
        if (got instanceof Number a && want instanceof Number b ? a.doubleValue() != b.doubleValue() : !Objects.equals(got, want)) {
            throw new AssertionError(what + ": got " + got + ", want " + want);
        }
    }

    static void check(String what, boolean ok) {
        if (!ok) throw new AssertionError(what);
    }

    /** An HTTP response. */
    record Res(int status, Map<String, List<String>> headers, String body, Map<String, Object> json) {
        String header(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) if (e.getKey().equalsIgnoreCase(name)) return e.getValue().get(0);
            return "";
        }

        /** A header as the echo upstream received it. */
        String up(String name) {
            Map<String, Object> hs = U.map(json.get("headers"));
            List<String> v = hs == null ? List.of() : U.strings(hs.get(name.toLowerCase()));
            return v.isEmpty() ? "" : v.get(0);
        }

        Object get(String k) { return json == null ? null : json.get(k); }

        List<Object> data() { return U.list(json.get("data")); }
    }

    static HttpClient noRedirect() { return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build(); }

    /** A client that keeps cookies and follows redirects, like a browser. */
    static HttpClient browser() {
        return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.ALWAYS)
            .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
    }

    static HttpClient sameCookies(HttpClient browser) {
        return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).cookieHandler(browser.cookieHandler().orElseThrow()).build();
    }

    static final HttpClient PLAIN = noRedirect();

    static Res send(HttpClient c, String method, String url, Map<String, String> headers, String body) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url));
            if (headers != null) headers.forEach(b::header);
            b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            HttpResponse<String> r = c.send(b.build(), HttpResponse.BodyHandlers.ofString());
            Map<String, Object> json = null;
            try {
                if (r.body().startsWith("{")) json = Json.parseObject(r.body());
            } catch (RuntimeException notJson) {
                // leave json null
            }
            return new Res(r.statusCode(), r.headers().map(), r.body(), json);
        } catch (IOException | InterruptedException e) {
            throw new AssertionError(method + " " + url + " failed: " + e, e);
        }
    }

    static String form(String... kv) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < kv.length; i += 2) {
            sb.append(i > 0 ? "&" : "").append(URLEncoder.encode(kv[i], StandardCharsets.UTF_8)).append('=').append(URLEncoder.encode(kv[i + 1], StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    static final Map<String, String> JSON = Map.of("Content-Type", "application/json");
    static final Map<String, String> FORM = Map.of("Content-Type", "application/x-www-form-urlencoded");

    static String url(HttpServer s) { return "http://127.0.0.1:" + s.getAddress().getPort(); }

    static HttpServer serve(HttpHandler h) throws IOException { return Http.listen(new InetSocketAddress("127.0.0.1", 0), h, null); }

    /** An upstream that describes the request it received. */
    static HttpServer echo(String name) throws IOException {
        return serve(ex -> {
            try (InputStream in = ex.getRequestBody()) {
                Map<String, Object> hs = new LinkedHashMap<>();
                ex.getRequestHeaders().forEach((k, v) -> hs.put(k.toLowerCase(), new ArrayList<Object>(v)));
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("name", name);
                out.put("method", ex.getRequestMethod());
                out.put("path", ex.getRequestURI().getPath());
                out.put("query", ex.getRequestURI().getRawQuery() == null ? "" : ex.getRequestURI().getRawQuery());
                out.put("host", ex.getRequestHeaders().getFirst("Host"));
                out.put("headers", hs);
                out.put("body", new String(in.readAllBytes(), StandardCharsets.UTF_8));
                kong4j.util.Hdr h = new kong4j.util.Hdr();
                h.set("X-Upstream", name);
                Http.json(ex, 200, h, out);
            } finally {
                ex.close();
            }
        });
    }

    record Cert(KeyPair keys, X509Certificate cert, String certPem, String keyPem) {}

    static Cert cert(String cn, boolean rsa) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(rsa ? "RSA" : "EC");
        if (rsa) g.initialize(2048);
        else g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        X509Certificate c = Pem.selfSigned(kp, cn, Instant.now().minusSeconds(3600), Instant.now().plusSeconds(86400), cn);
        return new Cert(kp, c, Pem.encode("CERTIFICATE", c.getEncoded()), Pem.encode("PRIVATE KEY", kp.getPrivate().getEncoded()));
    }

    /** A complete gateway: datastore, proxy, Admin API and admin UI, each on its own port. */
    static final class Env implements AutoCloseable {
        final Db db;
        final ProxyServer px;
        final HttpServer proxySrv, adminSrv, guiSrv, upstreamSrv;
        final String proxy, admin, gui, upstream;
        String token = "";
        private final List<HttpServer> extra = new ArrayList<>();

        Env() throws Exception { this(FileBackend.memory(), new Auth.Config()); }

        Env(Backend backend, Auth.Config auth) throws Exception {
            Plugins.registerAll();
            Plugins.nodeSecret = () -> "test-secret";
            db = new Db(backend);
            Dao dao = new Dao(db);
            dao.plugins = n -> {
                Plugin.Def d = Plugin.get(n);
                return d == null ? null : new Dao.PluginInfo(d.fields, d.validate, d.noConsumer);
            };
            px = new ProxyServer(db, new ProxyServer.Options());
            auth.secret = () -> "test-secret";
            AdminServer api = new AdminServer(dao, px, new AdminServer.Info(), new Auth(auth, db));
            proxySrv = serve(px);
            adminSrv = serve(api);
            guiSrv = serve(api.guiHandler());
            upstreamSrv = echo("up");
            proxy = url(proxySrv);
            admin = url(adminSrv);
            gui = url(guiSrv);
            upstream = url(upstreamSrv);
        }

        HttpServer also(HttpServer s) { extra.add(s); return s; }

        @Override
        public void close() {
            for (HttpServer s : List.of(proxySrv, adminSrv, guiSrv, upstreamSrv)) s.stop(0);
            for (HttpServer s : extra) s.stop(0);
        }

        /** An Admin API call with a JSON body. */
        Res call(String method, String path, Object body) {
            Map<String, String> h = new LinkedHashMap<>();
            if (body != null) h.put("Content-Type", "application/json");
            if (!token.isEmpty()) h.put("Kong-Admin-Token", token);
            return send(PLAIN, method, admin + path, h, body == null ? null : Json.write(body));
        }

        /** An Admin API call that must answer with the given status. */
        Res must(int want, String method, String path, Object body) {
            Res r = call(method, path, body);
            if (r.status != want) throw new AssertionError(method + " " + path + ": status " + r.status + ", want " + want + ": " + r.body);
            return r;
        }

        /** A request through the proxy; headers are given as alternating names and values. */
        Res req(String method, String path, String... headers) {
            Map<String, String> h = new LinkedHashMap<>();
            for (int i = 0; i < headers.length; i += 2) h.put(headers[i], headers[i + 1]);
            return send(PLAIN, method, proxy + path, h, null);
        }

        /** Creates a service pointing at the echo upstream plus one route. */
        void route(String name, Object... routeFields) {
            must(201, "POST", "/services", U.obj("name", name, "url", upstream));
            Map<String, Object> route = U.obj(routeFields);
            route.put("name", name);
            must(201, "POST", "/services/" + name + "/routes", route);
        }

        Res plugin(String scope, String name, Map<String, Object> config) {
            return must(201, "POST", scope + "/plugins", U.obj("name", name, "config", config == null ? new LinkedHashMap<>() : config));
        }
    }
}
