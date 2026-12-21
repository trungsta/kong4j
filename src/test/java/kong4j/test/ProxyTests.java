package kong4j.test;

import static kong4j.test.T.*;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import com.sun.net.httpserver.HttpServer;

import kong4j.sso.Jwt;
import kong4j.util.Http;
import kong4j.util.U;

final class ProxyTests {
    private ProxyTests() {}

    static void routing() throws Exception {
        try (Env e = new Env()) {
            e.must(201, "POST", "/services", U.obj("name", "s", "url", e.upstream + "/base"));
            Object[][] routes = {
                {"prefix", U.obj("paths", U.arr("/api"))},
                {"longer", U.obj("paths", U.arr("/api/v2"), "strip_path", false)},
                {"regex", U.obj("paths", U.arr("~/users/\\d+"))},
                {"host", U.obj("hosts", U.arr("shop.test"), "preserve_host", true)},
                {"wild", U.obj("hosts", U.arr("*.wild.test"))},
                {"hostpath", U.obj("hosts", U.arr("shop.test"), "paths", U.arr("/api"))},
                {"post", U.obj("methods", U.arr("POST"), "paths", U.arr("/api"))},
                {"hdr", U.obj("headers", U.obj("x-version", U.arr("beta")), "paths", U.arr("/api"))},
                {"secure", U.obj("paths", U.arr("/secure"), "protocols", U.arr("https"))},
            };
            for (Object[] r : routes) {
                Map<String, Object> body = U.map(r[1]);
                body.put("name", r[0]);
                e.must(201, "POST", "/services/s/routes", body);
            }
            expect("strip", path(e.req("GET", "/api/items")), "/base/items");
            expect("strip root", path(e.req("GET", "/api")), "/base");
            expect("longest prefix, no strip", path(e.req("GET", "/api/v2/x")), "/base/api/v2/x");
            expect("regex", path(e.req("GET", "/users/42/orders")), "/base/orders");
            expect("host", path(e.req("GET", "/anything", "Host", "shop.test")), "/base/anything");
            expect("wildcard host", path(e.req("GET", "/w", "Host", "a.wild.test")), "/base/w");
            expect("encoded path", path(e.req("GET", "/api/a%20b")), "/base/a b");

            Res r = e.req("GET", "/anything", "Host", "shop.test");
            expect("preserve_host", r.get("host"), "shop.test");
            r = e.req("GET", "/api/x?q=1&q=2");
            expect("query", r.get("query"), "q=1&q=2");
            expect("upstream host", r.get("host"), e.upstream.substring(7));
            expect("x-forwarded-prefix", r.up("X-Forwarded-Prefix"), "/api");
            expect("x-forwarded-for", r.up("X-Forwarded-For"), "127.0.0.1");
            check("kong headers", !r.header("Via").isEmpty() && !r.header("X-Kong-Upstream-Latency").isEmpty() && r.header("X-Kong-Request-Id").length() == 32);
            Res posted = send(PLAIN, "POST", e.proxy + "/api/echo", Map.of("Content-Type", "text/plain"), "hello body");
            expect("body forwarded", posted.get("body"), "hello body");

            // More specific routes win: host+path > path, method+path > path, header+path > path.
            for (String n : new String[] {"hostpath", "post", "hdr"}) {
                e.plugin("/routes/" + n, "request-transformer", U.obj("add", U.obj("headers", U.arr("x-test-route:" + n))));
            }
            expect("host+path", e.req("GET", "/api/x", "Host", "shop.test").up("X-Test-Route"), "hostpath");
            expect("method+path", send(PLAIN, "POST", e.proxy + "/api/x", null, null).up("X-Test-Route"), "post");
            expect("header+path", e.req("GET", "/api/x", "X-Version", "beta").up("X-Test-Route"), "hdr");
            expect("header miss", e.req("GET", "/api/x", "X-Version", "ga").up("X-Test-Route"), "");

            r = e.req("GET", "/nothing-here");
            expect("no route", r.status(), 404);
            expect("no route msg", r.get("message"), "no Route matched with those values");
            r = e.req("GET", "/secure");
            expect("https only", r.status(), 426);
            expect("https only msg", r.get("message"), "Please use HTTPS protocol");

            e.must(200, "PATCH", "/services/s", U.obj("enabled", false));
            expect("disabled", e.req("GET", "/api").status(), 404);
        }
    }

    private static String path(Res r) {
        if (r.status() != 200) throw new AssertionError("status " + r.status() + ": " + r.body());
        return (String) r.get("path");
    }

    static void tlsAndSni() throws Exception {
        try (Env e = new Env()) {
            e.route("s", "paths", U.arr("/"));
            Cert c = cert("api.test", false), w = cert("wild.test", true);
            e.must(201, "POST", "/certificates", U.obj("cert", c.certPem(), "key", c.keyPem(), "snis", U.arr("api.test")));
            e.must(201, "POST", "/certificates", U.obj("cert", w.certPem(), "key", w.keyPem(), "snis", U.arr("*.wild.test")));
            // No default certificate here: only SNI matches can be served.
            HttpServer tls = e.also(Http.listen(new InetSocketAddress("127.0.0.1", 0), e.px, e.px.sslContext()));
            for (String[] sc : new String[][] {{"api.test", "api.test"}, {"x.wild.test", "wild.test"}}) {
                // A fresh context per connection, so that no TLS session is resumed.
                SSLContext trustAll = SSLContext.getInstance("TLS");
                trustAll.init(null, new TrustManager[] {new X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] chain, String a) { }
                    @Override public void checkServerTrusted(X509Certificate[] chain, String a) { }
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }}, null);
                try (SSLSocket s = (SSLSocket) trustAll.getSocketFactory().createSocket("127.0.0.1", tls.getAddress().getPort())) {
                    SSLParameters p = s.getSSLParameters();
                    p.setServerNames(java.util.List.of(new SNIHostName(sc[0])));
                    s.setSSLParameters(p);
                    s.startHandshake();
                    X509Certificate served = (X509Certificate) s.getSession().getPeerCertificates()[0];
                    expect("certificate for " + sc[0], served.getSubjectX500Principal().getName(), "CN=" + sc[1]);
                    s.getOutputStream().write(("GET /x HTTP/1.1\r\nHost: " + sc[0] + "\r\nConnection: close\r\n\r\n").getBytes());
                    String resp = new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    check("https proxied: " + resp, resp.startsWith("HTTP/1.1 200") && resp.contains("\"x-forwarded-proto\":[\"https\"]"));
                }
            }
        }
    }

    private static String basic(String u, String p) { return "Basic " + Base64.getEncoder().encodeToString((u + ":" + p).getBytes()); }

    static void authPlugins() throws Exception {
        try (Env e = new Env()) {
            for (String n : new String[] {"key", "basic", "jwt", "anon"}) e.route(n, "paths", U.arr("/" + n));
            e.must(201, "POST", "/consumers", U.obj("username", "alice", "custom_id", "A-1"));
            e.must(201, "POST", "/consumers", U.obj("username", "guest"));
            e.must(201, "POST", "/consumers/alice/key-auth", U.obj("key", "alice-key"));
            e.must(201, "POST", "/consumers/alice/basic-auth", U.obj("username", "alice", "password", "s3cret"));
            e.must(201, "POST", "/consumers/alice/jwt", U.obj("key", "alice-iss", "secret", "jwt-secret"));
            e.must(201, "POST", "/consumers/alice/acls", U.obj("group", "staff"));

            e.plugin("/routes/key", "key-auth", U.obj("hide_credentials", true));
            Res r = e.req("GET", "/key");
            expect("no key", r.status(), 401);
            expect("no key msg", r.get("message"), "No API key found in request");
            expect("bad key", e.req("GET", "/key", "apikey", "nope").status(), 401);
            r = e.req("GET", "/key", "apikey", "alice-key");
            expect("key ok", r.status(), 200);
            expect("consumer header", r.up("X-Consumer-Username"), "alice");
            expect("custom id header", r.up("X-Consumer-Custom-Id"), "A-1");
            expect("hidden", r.up("apikey"), "");
            r = e.req("GET", "/key?apikey=alice-key&a=1");
            expect("key in query", r.status(), 200);
            expect("query hidden", r.get("query"), "a=1");

            Res acl = e.plugin("/routes/key", "acl", U.obj("deny", U.arr("staff")));
            expect("acl deny", e.req("GET", "/key", "apikey", "alice-key").status(), 403);
            e.must(200, "PATCH", "/plugins/" + acl.get("id"), U.obj("config", U.obj("deny", null, "allow", U.arr("staff"))));
            r = e.req("GET", "/key", "apikey", "alice-key");
            expect("acl allow", r.status(), 200);
            expect("groups header", r.up("X-Consumer-Groups"), "staff");
            expect("acl needs allow or deny", e.call("POST", "/routes/key/plugins", U.obj("name", "acl", "config", U.obj())).status(), 400);

            e.plugin("/routes/basic", "basic-auth", null);
            expect("basic challenge", e.req("GET", "/basic").header("WWW-Authenticate"), "Basic realm=\"service\"");
            expect("basic ok", e.req("GET", "/basic", "Authorization", basic("alice", "s3cret")).status(), 200);
            expect("basic bad", e.req("GET", "/basic", "Authorization", basic("alice", "wrong")).status(), 401);
            String stored = (String) e.must(200, "GET", "/consumers/alice/basic-auth/alice", null).get("password");
            check("password hashed", !stored.equals("s3cret") && stored.length() == 40);

            e.plugin("/routes/jwt", "jwt", U.obj("claims_to_verify", U.arr("exp")));
            double exp = System.currentTimeMillis() / 1000.0 + 3600;
            expect("jwt none", e.req("GET", "/jwt").status(), 401);
            expect("jwt ok", e.req("GET", "/jwt", "Authorization", "Bearer " + hs("jwt-secret", "alice-iss", exp)).status(), 200);
            expect("jwt bad sig", e.req("GET", "/jwt", "Authorization", "Bearer " + hs("other", "alice-iss", exp)).get("message"), "Invalid signature");
            expect("jwt expired", e.req("GET", "/jwt", "Authorization", "Bearer " + hs("jwt-secret", "alice-iss", 1000)).status(), 401);
            expect("jwt unknown iss", e.req("GET", "/jwt", "Authorization", "Bearer " + hs("jwt-secret", "nobody", exp)).get("message"), "No credentials found for given 'iss'");
            // alg=none must never be accepted.
            String none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." + hs("x", "alice-iss", exp).split("\\.")[1] + ".";
            expect("jwt alg none", e.req("GET", "/jwt", "Authorization", "Bearer " + none).status(), 401);

            // Anonymous fallback and consumer-scoped plugins.
            e.plugin("/routes/anon", "key-auth", U.obj("anonymous", "guest"));
            e.must(201, "POST", "/consumers/guest/plugins", U.obj("name", "request-termination", "config", U.obj("status_code", 418, "message", "guests get tea")));
            r = e.req("GET", "/anon");
            expect("anonymous consumer plugin", r.status(), 418);
            expect("anonymous message", r.get("message"), "guests get tea");
            r = e.req("GET", "/anon", "apikey", "alice-key");
            expect("authenticated passes", r.status(), 200);
            expect("not anonymous", r.up("X-Anonymous-Consumer"), "");
        }
    }

    private static String hs(String secret, String iss, double exp) {
        return Jwt.sign("HS256", "", secret.getBytes(), U.obj("iss", iss, "exp", exp));
    }

    static void trafficPlugins() throws Exception {
        try (Env e = new Env()) {
            for (String n : new String[] {"rl", "cors", "tx", "ip", "term", "size", "bot"}) e.route(n, "paths", U.arr("/" + n));
            e.plugin("/routes/rl", "rate-limiting", U.obj("minute", 3, "limit_by", "header", "header_name", "x-client"));
            for (int i = 0; i < 3; i++) {
                Res r = e.req("GET", "/rl", "X-Client", "a");
                expect("under limit", r.status(), 200);
                expect("remaining", r.header("X-RateLimit-Remaining-Minute"), Integer.toString(2 - i));
                expect("limit", r.header("RateLimit-Limit"), "3");
            }
            Res r = e.req("GET", "/rl", "X-Client", "a");
            expect("over limit", r.status(), 429);
            expect("over message", r.get("message"), "API rate limit exceeded");
            check("retry-after", !r.header("Retry-After").isEmpty());
            expect("other client unaffected", e.req("GET", "/rl", "X-Client", "b").status(), 200);
            expect("cluster policy refused", e.call("POST", "/plugins", U.obj("name", "rate-limiting", "config", U.obj("minute", 1, "policy", "cluster"))).status(), 400);

            e.plugin("/routes/cors", "cors", U.obj("origins", U.arr("https://app.test"), "credentials", true, "max_age", 600, "exposed_headers", U.arr("X-Total")));
            r = e.req("OPTIONS", "/cors", "Origin", "https://app.test", "Access-Control-Request-Method", "PUT", "Access-Control-Request-Headers", "x-a");
            expect("preflight", r.status(), 200);
            expect("preflight origin", r.header("Access-Control-Allow-Origin"), "https://app.test");
            expect("preflight headers", r.header("Access-Control-Allow-Headers"), "x-a");
            expect("preflight creds", r.header("Access-Control-Allow-Credentials"), "true");
            expect("preflight max age", r.header("Access-Control-Max-Age"), "600");
            r = e.req("GET", "/cors", "Origin", "https://app.test");
            expect("cors simple", r.header("Access-Control-Allow-Origin"), "https://app.test");
            expect("cors exposed", r.header("Access-Control-Expose-Headers"), "X-Total");
            expect("cors other origin", e.req("GET", "/cors", "Origin", "https://evil.test").header("Access-Control-Allow-Origin"), "");

            e.plugin("/routes/tx", "request-transformer", U.obj("add", U.obj("headers", U.arr("x-added:1"), "querystring", U.arr("v:2")),
                "remove", U.obj("headers", U.arr("x-secret")), "replace", U.obj("uri", "/rewritten")));
            e.plugin("/routes/tx", "response-transformer", U.obj(
                "add", U.obj("headers", U.arr("x-gateway:kong4j"), "json", U.arr("extra:42"), "json_types", U.arr("number")),
                "remove", U.obj("headers", U.arr("x-upstream"), "json", U.arr("body"))));
            e.plugin("/routes/tx", "correlation-id", U.obj("header_name", "X-Trace", "generator", "uuid", "echo_downstream", true));
            r = e.req("GET", "/tx/abc", "X-Secret", "hide");
            expect("tx uri", r.get("path"), "/rewritten");
            expect("tx query", r.get("query"), "v=2");
            expect("tx add", r.up("X-Added"), "1");
            expect("tx remove", r.up("X-Secret"), "");
            expect("resp add header", r.header("X-Gateway"), "kong4j");
            expect("resp remove header", r.header("X-Upstream"), "");
            expect("resp json add", r.get("extra"), 42);
            check("json key removed", !r.json().containsKey("body"));
            check("correlation id", r.header("X-Trace").length() == 36 && r.header("X-Trace").equals(r.up("X-Trace")));

            Res ip = e.plugin("/routes/ip", "ip-restriction", U.obj("deny", U.arr("127.0.0.0/8")));
            r = e.req("GET", "/ip");
            expect("ip denied", r.status(), 403);
            expect("ip message", r.get("message"), "Your IP address is not allowed");
            e.must(200, "PATCH", "/plugins/" + ip.get("id"), U.obj("config", U.obj("deny", null, "allow", U.arr("127.0.0.1"))));
            expect("ip allowed", e.req("GET", "/ip").status(), 200);
            expect("bad cidr", e.call("POST", "/plugins", U.obj("name", "ip-restriction", "config", U.obj("allow", U.arr("not-an-ip")))).status(), 400);

            e.plugin("/routes/term", "request-termination", U.obj("status_code", 503));
            r = e.req("GET", "/term");
            expect("terminated", r.status(), 503);
            expect("terminated message", r.get("message"), "Service unavailable");

            e.plugin("/routes/size", "request-size-limiting", U.obj("allowed_payload_size", 1, "size_unit", "kilobytes"));
            expect("too large", send(PLAIN, "POST", e.proxy + "/size", null, "x".repeat(2000)).status(), 413);
            expect("small enough", send(PLAIN, "POST", e.proxy + "/size", null, "tiny").status(), 200);

            e.plugin("/routes/bot", "bot-detection", U.obj("deny", U.arr("(?i)badbot")));
            expect("bot", e.req("GET", "/bot", "User-Agent", "BadBot/1.0").status(), 403);
            expect("human", e.req("GET", "/bot", "User-Agent", "Mozilla/5.0").status(), 200);

            // Plugin precedence: a route-scoped instance overrides the global one.
            e.plugin("", "request-termination", U.obj("status_code", 410, "message", "global"));
            expect("route plugin wins", e.req("GET", "/term").status(), 503);
            expect("global applies elsewhere", e.req("GET", "/bot").status(), 410);
        }
    }

    static void loadBalancing() throws Exception {
        try (Env e = new Env()) {
            HttpServer a = e.also(echo("a")), b = e.also(echo("b"));
            String addrA = url(a).substring(7), addrB = url(b).substring(7), dead;
            try (ServerSocket s = new ServerSocket(0)) {
                dead = "127.0.0.1:" + s.getLocalPort();
            }
            e.must(201, "POST", "/upstreams", U.obj("name", "pool"));
            e.must(201, "POST", "/upstreams/pool/targets", U.obj("target", addrA, "weight", 300));
            e.must(201, "POST", "/upstreams/pool/targets", U.obj("target", addrB, "weight", 100));
            e.must(201, "POST", "/services", U.obj("name", "lb", "host", "pool", "port", 80));
            e.must(201, "POST", "/services/lb/routes", U.obj("name", "lb", "paths", U.arr("/lb")));

            Map<String, Integer> got = count(e, 400);
            check("weighted round-robin: " + got, got.get("a") == 300 && got.get("b") == 100);
            expect("host header is the upstream name for ip targets", e.req("GET", "/lb").get("host"), "pool");

            // A dead target is retried transparently and then ejected by passive checks.
            e.must(200, "PATCH", "/upstreams/pool", U.obj("healthchecks", U.obj("passive", U.obj("unhealthy", U.obj("tcp_failures", 2)))));
            e.must(201, "POST", "/upstreams/pool/targets", U.obj("target", dead, "weight", 400));
            got = count(e, 200);
            check("requests failed with a dead target: " + got, got.getOrDefault("a", 0) + got.getOrDefault("b", 0) == 200);
            Map<String, Object> states = new HashMap<>();
            for (Object h : e.must(200, "GET", "/upstreams/pool/health", null).data()) states.put((String) U.map(h).get("target"), U.map(h).get("health"));
            expect("dead target", states.get(dead), "UNHEALTHY");
            expect("live target", states.get(addrA), "HEALTHY");

            // Manual health control.
            e.must(204, "PUT", "/upstreams/pool/targets/" + addrA + "/unhealthy", null);
            expect("only b serves", count(e, 50).get("b"), 50);
            e.must(204, "PUT", "/upstreams/pool/targets/" + addrA + "/healthy", null);

            // Consistent hashing pins a client to one target.
            e.must(200, "PATCH", "/upstreams/pool", U.obj("hash_on", "header", "hash_on_header", "x-user"));
            for (String u : new String[] {"u1", "u2", "u3", "u4", "u5"}) {
                Map<String, Integer> spread = new HashMap<>();
                for (int i = 0; i < 20; i++) spread.merge(e.req("GET", "/lb", "X-User", u).header("X-Upstream"), 1, Integer::sum);
                check("consistent hashing for " + u + " spread over " + spread, spread.size() == 1);
            }

            // No healthy targets left.
            e.must(204, "DELETE", "/upstreams/pool/targets/" + addrA, null);
            e.must(204, "DELETE", "/upstreams/pool/targets/" + addrB, null);
            Res r = e.req("GET", "/lb");
            expect("no peer", r.status(), 503);
            expect("no peer msg", r.get("message"), "failure to get a peer from the ring-balancer");

            // A service pointing at nothing answers 502.
            e.must(201, "POST", "/services", U.obj("name", "down", "url", "http://" + dead, "retries", 0));
            e.must(201, "POST", "/services/down/routes", U.obj("name", "down", "paths", U.arr("/down")));
            r = e.req("GET", "/down");
            expect("bad gateway", r.status(), 502);
            expect("bad gateway msg", r.get("message"), "An invalid response was received from the upstream server");
        }
    }

    private static Map<String, Integer> count(Env e, int n) {
        Map<String, Integer> got = new HashMap<>();
        for (int i = 0; i < n; i++) {
            Res r = e.req("GET", "/lb");
            if (r.status() != 200) throw new AssertionError("status " + r.status() + ": " + r.body());
            got.merge(r.header("X-Upstream"), 1, Integer::sum);
        }
        return got;
    }

}
