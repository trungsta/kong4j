package kong4j.test;

import static kong4j.test.T.*;

import java.util.HashSet;
import java.util.Set;

import kong4j.util.U;

final class AdminTests {
    private AdminTests() {}

    static void crud() throws Exception {
        try (Env e = new Env()) {
            Res root = e.must(200, "GET", "/", null);
            expect("version", root.get("version"), "3.9.1");
            expect("tagline", root.get("tagline"), "Welcome to kong");

            Res svc = e.must(201, "POST", "/services", U.obj("name", "a", "url", "https://example.com:8443/api"));
            expect("protocol", svc.get("protocol"), "https");
            expect("port", svc.get("port"), 8443);
            expect("path", svc.get("path"), "/api");
            expect("retries default", svc.get("retries"), 5);
            String id = (String) svc.get("id");

            // Kong's error shapes.
            Res r = e.call("POST", "/services", U.obj("name", "a", "host", "x"));
            expect("dup status", r.status(), 409);
            expect("dup name", r.get("name"), "unique constraint violation");
            expect("dup message", r.get("message"), "UNIQUE violation detected on '{name=\"a\"}'");
            r = e.call("POST", "/services", U.obj("name", "b"));
            expect("invalid status", r.status(), 400);
            expect("invalid message", r.get("message"), "schema violation (host: required field missing)");
            expect("invalid code", r.get("code"), 2);
            r = e.call("POST", "/services", U.obj("name", "b", "port", "abc", "foo", 1));
            expect("multiple", r.get("message"), "3 schema violations (foo: unknown field; host: required field missing; port: expected an integer)");
            r = e.call("POST", "/routes", U.obj("paths", U.arr("/x"), "service", U.obj("id", "00000000-0000-4000-8000-000000000000")));
            expect("fk status", r.status(), 400);
            expect("fk name", r.get("name"), "foreign key violation");
            r = e.call("GET", "/services/nope", null);
            expect("404", r.status(), 404);
            expect("404 body", r.get("message"), "Not found");
            r = send(PLAIN, "POST", e.admin + "/services", JSON, "{not json");
            expect("bad json", r.get("message"), "Cannot parse JSON body");

            // Lookup by id and by name, PATCH, PUT upsert.
            expect("by id", e.must(200, "GET", "/services/" + id, null).get("name"), "a");
            expect("patched", e.must(200, "PATCH", "/services/a", U.obj("retries", 1)).get("retries"), 1);
            Res put = e.must(200, "PUT", "/services/a", U.obj("host", "other.test"));
            expect("put keeps id", put.get("id"), id);
            expect("put resets defaults", put.get("retries"), 5);
            expect("put resets path", put.get("path"), null);
            expect("put creates with id", e.must(200, "PUT", "/services/11111111-1111-4111-8111-111111111111", U.obj("host", "new.test", "name", "c")).get("id"),
                "11111111-1111-4111-8111-111111111111");
            expect("put by name creates", e.must(200, "PUT", "/services/d", U.obj("host", "d.test")).get("name"), "d");

            // Form encoding, the way Kong's docs use curl -d.
            r = send(PLAIN, "POST", e.admin + "/services/a/routes", FORM,
                "name=r1&paths[]=/one&paths[]=/two&strip_path=false&regex_priority=3&headers.x-env[]=prod");
            expect("form status", r.status(), 201);
            expect("form bool", r.get("strip_path"), false);
            expect("form number", r.get("regex_priority"), 3);
            expect("form array", String.valueOf(r.get("paths")), "[/one, /two]");
            expect("form map", String.valueOf(r.get("headers")), "{x-env=[prod]}");

            // Nested and reverse lookups.
            expect("nested list", e.must(200, "GET", "/services/a/routes", null).data().size(), 1);
            expect("reverse", e.must(200, "GET", "/routes/r1/service", null).get("name"), "a");
            expect("nested wrong parent", e.call("GET", "/services/c/routes/r1", null).status(), 404);

            // Deleting a service that still has routes is refused, as in Kong.
            r = e.call("DELETE", "/services/a", null);
            expect("restrict", r.status(), 400);
            expect("restrict msg", r.get("message"), "an existing 'routes' entity references this 'services' entity");
            e.must(204, "DELETE", "/routes/r1", null);
            e.must(204, "DELETE", "/services/a", null);
            e.must(204, "DELETE", "/services/a", null); // idempotent

            // Pagination.
            for (int i = 0; i < 7; i++) e.must(201, "POST", "/consumers", U.obj("username", "user" + i, "tags", U.arr("t", "n" + i % 2)));
            Set<Object> seen = new HashSet<>();
            String path = "/consumers?size=3";
            int pages = 0;
            while (path != null) {
                Res page = e.must(200, "GET", path, null);
                for (Object c : page.data()) seen.add(U.map(c).get("username"));
                path = (String) page.get("next");
                pages++;
            }
            expect("pages", pages, 3);
            expect("paged all", seen.size(), 7);
            expect("tags and", e.must(200, "GET", "/consumers?tags=t,n1", null).data().size(), 3);
            expect("tags or", e.must(200, "GET", "/consumers?tags=n0/n1", null).data().size(), 7);
            r = e.call("GET", "/consumers?size=5000", null);
            expect("size", r.status(), 400);
            expect("size name", r.get("name"), "invalid size");

            // Credentials and cascade.
            Res key = e.must(201, "POST", "/consumers/user0/key-auth", U.obj());
            expect("key generated", ((String) key.get("key")).length(), 32);
            e.must(201, "POST", "/consumers/user0/acls", U.obj("group", "admins"));
            expect("acl dup", e.call("POST", "/consumers/user0/acls", U.obj("group", "admins")).status(), 409);
            expect("key by value", e.must(200, "GET", "/consumers/user0/key-auth/" + key.get("key"), null).get("id"), key.get("id"));
            expect("top level creds", e.must(200, "GET", "/key-auths", null).data().size(), 1);
            expect("cred consumer", e.must(200, "GET", "/key-auths/" + key.get("id") + "/consumer", null).get("username"), "user0");
            e.must(204, "DELETE", "/consumers/user0", null);
            expect("cascade", e.must(200, "GET", "/key-auths", null).data().size(), 0);
            expect("cascade acls", e.must(200, "GET", "/acls", null).data().size(), 0);

            // Plugins.
            r = e.call("POST", "/plugins", U.obj("name", "nope"));
            expect("unknown plugin", r.get("message"), "schema violation (name: plugin 'nope' not enabled; add it to the 'plugins' configuration property)");
            Res p = e.must(201, "POST", "/plugins", U.obj("name", "rate-limiting", "config", U.obj("minute", 5)));
            expect("plugin default", U.map(p.get("config")).get("policy"), "local");
            expect("plugin scope dup", e.call("POST", "/plugins", U.obj("name", "rate-limiting", "config", U.obj("minute", 5))).status(), 409);
            r = e.call("POST", "/plugins", U.obj("name", "rate-limiting", "config", U.obj("minute", "x", "bogus", 1)));
            expect("plugin config", r.status(), 400);
            String msg = (String) r.get("message");
            check("plugin config message: " + msg, msg.contains("config.bogus: unknown field") && msg.contains("config.minute: expected a number"));
            Res patched = e.must(200, "PATCH", "/plugins/" + p.get("id"), U.obj("config", U.obj("hour", 100)));
            expect("plugin patch merges config", U.map(patched.get("config")).get("minute"), 5);
            r = send(PLAIN, "POST", e.admin + "/plugins", FORM, "name=key-auth&config.key_names[]=x-key&config.hide_credentials=true");
            expect("plugin form", r.status(), 201);
            expect("enabled", U.list(e.must(200, "GET", "/plugins/enabled", null).get("enabled_plugins")).size(), 18);

            // Schemas and validation.
            check("schema", U.list(e.must(200, "GET", "/schemas/services", null).get("fields")).size() >= 10);
            e.must(200, "GET", "/schemas/plugins/openid-connect", null);
            e.must(200, "POST", "/schemas/services/validate", U.obj("host", "ok.test"));
            expect("validate", e.call("POST", "/schemas/services/validate", U.obj("host", 5)).status(), 400);
            expect("validate does not store", e.must(200, "GET", "/services", null).data().size(), 2);

            // Workspace prefix, status, unsupported methods.
            e.must(200, "GET", "/default/services", null);
            expect("db reachable", U.map(e.must(200, "GET", "/status", null).get("database")).get("reachable"), true);
            expect("405", e.call("POST", "/services/d", U.obj()).status(), 405);
        }
    }

    static void certificatesAndDeclarative() throws Exception {
        try (Env e = new Env()) {
            Cert c = cert("api.test", false);
            Res cr = e.must(201, "POST", "/certificates", U.obj("cert", c.certPem(), "key", c.keyPem(), "snis", U.arr("api.test", "*.wild.test")));
            expect("snis", U.list(cr.get("snis")).size(), 2);
            expect("sni entities", e.must(200, "GET", "/snis", null).data().size(), 2);
            expect("bad key", e.call("POST", "/certificates", U.obj("cert", c.certPem(), "key", "nope")).status(), 400);
            expect("mismatched key", e.call("POST", "/certificates", U.obj("cert", c.certPem(), "key", cert("x", false).keyPem())).status(), 400);
            e.must(200, "PATCH", "/certificates/" + cr.get("id"), U.obj("snis", U.arr("api.test")));
            expect("sni removed", e.must(200, "GET", "/snis", null).data().size(), 1);

            String doc = """
                _format_version: "3.0"
                services:
                - name: svc
                  url: %s
                  routes:
                  - name: r
                    paths: [/d]
                  plugins:
                  - name: key-auth
                consumers:
                - username: bob
                  keyauth_credentials:
                  - key: bob-key
                  basicauth_credentials:
                  - username: bob
                    password: pw
                upstreams:
                - name: pool
                  targets:
                  - target: 10.0.0.1:80
                    weight: 10
                plugins:
                - name: rate-limiting
                  consumer: bob
                  config: {minute: 20}
                """.formatted(e.upstream);
            e.must(201, "POST", "/config", U.obj("config", doc));
            expect("certs wiped", e.must(200, "GET", "/certificates", null).data().size(), 0);
            expect("targets", e.must(200, "GET", "/upstreams/pool/targets", null).data().size(), 1);
            expect("nested plugin", e.must(200, "GET", "/services/svc/plugins", null).data().size(), 1);
            expect("consumer plugin", e.must(200, "GET", "/consumers/bob/plugins", null).data().size(), 1);
            expect("no key", e.req("GET", "/d").status(), 401);
            expect("with key", e.req("GET", "/d", "apikey", "bob-key").status(), 200);
            String hash = (String) e.must(200, "GET", "/consumers/bob/basic-auth/bob", null).get("password");

            // Export and re-import must be lossless, including already-hashed passwords.
            String exported = (String) e.must(200, "GET", "/config", null).get("config");
            check("yaml numbers are plain", exported.contains("weight: 10") && !exported.contains("E9"));
            e.must(201, "POST", "/config", U.obj("config", exported));
            expect("round trip", e.req("GET", "/d", "apikey", "bob-key").status(), 200);
            expect("hash kept", e.must(200, "GET", "/consumers/bob/basic-auth/bob", null).get("password"), hash);
            Res bad = e.call("POST", "/config", U.obj("config", "services:\n- name: x\n"));
            expect("bad config", bad.status(), 400);
            expect("bad config keeps old", e.req("GET", "/d", "apikey", "bob-key").status(), 200);
        }
    }
}
