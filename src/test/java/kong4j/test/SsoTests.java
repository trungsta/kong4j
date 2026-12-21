package kong4j.test;

import static kong4j.test.T.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.function.Consumer;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import kong4j.admin.Auth;
import kong4j.plugin.Ctx;
import kong4j.sso.Codec;
import kong4j.sso.Jwt;
import kong4j.store.FileBackend;
import kong4j.test.Idp.OidcIdp;
import kong4j.test.Idp.SamlIdp;
import kong4j.util.U;

final class SsoTests {
    private SsoTests() {}

    private static String[] bearer(String tok) { return new String[] {"Authorization", "Bearer " + tok}; }

    static void oidcTokens() throws Exception {
        try (Env e = new Env(); OidcIdp idp = new OidcIdp(); OidcIdp other = new OidcIdp()) {
            e.route("api", "paths", U.arr("/api"));
            e.must(201, "POST", "/consumers", U.obj("username", "alice@example.com"));
            e.plugin("/routes/api", "openid-connect", U.obj("issuer", idp.url, "client_id", U.arr("gateway"), "client_secret", U.arr("gw-secret"),
                "auth_methods", U.arr("bearer", "introspection", "client_credentials"), "scopes_required", U.arr("read"), "audience_required", U.arr("orders-api"),
                "consumer_claim", U.arr("preferred_username"), "consumer_optional", true,
                "upstream_headers_claims", U.arr("sub"), "upstream_headers_names", U.arr("X-User")));

            Res r = e.req("GET", "/api");
            expect("no token", r.status(), 401);
            check("challenge", r.header("WWW-Authenticate").startsWith("Bearer"));
            String good = idp.token("alice@example.com");
            r = e.req("GET", "/api", bearer(good));
            expect("valid token", r.status(), 200);
            expect("token forwarded", r.up("Authorization"), "Bearer " + good);
            expect("consumer mapped", r.up("X-Consumer-Username"), "alice@example.com");
            expect("claim header", r.up("X-User"), "alice@example.com");
            r = e.req("GET", "/api", bearer(idp.token("stranger")));
            expect("optional consumer", r.status(), 200);
            expect("credential id", r.up("X-Credential-Identifier"), "stranger");

            // Everything that must be refused.
            String[] parts = good.split("\\.");
            String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8).replace("alice", "admin");
            String tampered = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
            expect("tampered payload", e.req("GET", "/api", bearer(tampered)).status(), 401);
            expect("expired", e.req("GET", "/api", bearer(idp.token("a", "exp", System.currentTimeMillis() / 1000 - 60))).status(), 401);
            expect("wrong issuer", e.req("GET", "/api", bearer(idp.token("a", "iss", "https://evil.test"))).status(), 401);
            expect("foreign key", e.req("GET", "/api", bearer(other.token("a", "iss", idp.url))).status(), 401);
            expect("alg none", e.req("GET", "/api", bearer("eyJhbGciOiJub25lIn0." + parts[1] + ".")).status(), 401);
            // Key confusion: HS256 "signed" with the provider's public key bytes.
            String hs = Jwt.sign("HS256", "k1", idp.keys.keys().getPublic().getEncoded(),
                U.obj("iss", idp.url, "sub", "x", "aud", "orders-api", "scope", "read", "exp", System.currentTimeMillis() / 1000 + 60));
            expect("hs256 confusion", e.req("GET", "/api", bearer(hs)).status(), 401);
            expect("missing scope", e.req("GET", "/api", bearer(idp.token("a", "scope", "openid"))).status(), 403);
            expect("wrong audience", e.req("GET", "/api", bearer(idp.token("a", "aud", "other"))).status(), 403);

            // Opaque tokens go through introspection.
            expect("introspection active, but not for this audience", e.req("GET", "/api", bearer("opaque-good")).status(), 403);
            expect("introspection inactive", e.req("GET", "/api", bearer("opaque-bad")).status(), 401);

            // Client credentials presented as Basic auth are exchanged for a token.
            r = e.req("GET", "/api", "Authorization", "Basic " + Base64.getEncoder().encodeToString("svc:svc-secret".getBytes()));
            expect("client credentials", r.status(), 200);
            check("upstream gets the access token", r.up("Authorization").startsWith("Bearer ey"));
            expect("bad client credentials", e.req("GET", "/api", "Authorization", "Basic " + Base64.getEncoder().encodeToString("svc:wrong".getBytes())).status(), 401);
        }
    }

    static void oidcLogin() throws Exception {
        try (Env e = new Env(); OidcIdp idp = new OidcIdp()) {
            e.route("app", "paths", U.arr("/app"), "strip_path", false);
            e.plugin("/routes/app", "openid-connect", U.obj("issuer", idp.url, "client_id", U.arr("gateway"), "client_secret", U.arr("gw-secret"),
                "auth_methods", U.arr("authorization_code", "session"), "logout_uri_suffix", "/logout", "authenticated_groups_claim", U.arr("groups")));
            e.plugin("/routes/app", "acl", U.obj("allow", U.arr("gateway-admins"), "always_use_authenticated_groups", true));

            Res r = e.req("GET", "/app/page?x=1");
            expect("redirect to idp", r.status(), 302);
            URI loc = URI.create(r.header("Location"));
            expect("idp location", loc.getScheme() + "://" + loc.getAuthority() + loc.getPath(), idp.url + "/authorize");
            expect("pkce", Ctx.parseQuery(loc.getRawQuery()).get("code_challenge_method").get(0), "S256");
            expect("api calls are not redirected", send(PLAIN, "POST", e.proxy + "/app/page", null, null).status(), 401);

            HttpClient b = browser();
            r = send(b, "GET", e.proxy + "/app/page?x=1", null, null);
            expect("signed in", r.status(), 200);
            expect("landed on the page", r.get("path"), "/app/page");
            expect("query kept, code stripped", r.get("query"), "x=1");
            check("upstream gets the access token", r.up("Authorization").startsWith("Bearer ey"));
            expect("groups for acl", r.up("X-Consumer-Groups"), "gateway-admins");
            int logins = idp.logins;
            expect("session reused", send(b, "GET", e.proxy + "/app/other", null, null).status(), 200);
            expect("no second login", idp.logins, logins);

            // A forged callback (state not from this browser) is refused.
            expect("forged callback", e.req("GET", "/app/page?code=abc&state=xyz").status(), 401);

            // Someone outside the allowed group signs in but is refused by the ACL.
            idp.groups = java.util.List.of("interns");
            expect("acl on idp groups", send(browser(), "GET", e.proxy + "/app/page", null, null).status(), 403);

            // Logout clears the session.
            HttpClient nr = sameCookies(b);
            expect("logout redirects to idp", send(nr, "GET", e.proxy + "/app/logout", null, null).header("Location"), idp.url + "/logout");
            expect("signed out", send(nr, "GET", e.proxy + "/app/page", null, null).status(), 302);
        }
    }

    private static Map<String, Object> samlConfig(SamlIdp idp, String issuer) {
        return U.obj("issuer", issuer, "idp_sso_url", idp.url + "/sso", "idp_certificate", idp.cert.certPem(), "assertion_consumer_path", "/consume", "groups_attribute", "groups");
    }

    static void samlPlugin() throws Exception {
        try (Env e = new Env(); SamlIdp idp = new SamlIdp(); SamlIdp otherIdp = new SamlIdp()) {
            e.route("portal", "paths", U.arr("/portal"), "strip_path", false);
            e.must(201, "POST", "/consumers", U.obj("username", "carol@example.com"));
            e.plugin("/routes/portal", "saml", samlConfig(idp, "urn:kong4j:portal"));
            e.plugin("/routes/portal", "acl", U.obj("allow", U.arr("ops"), "always_use_authenticated_groups", true));
            String acs = e.proxy + "/portal/consume";

            Res r = e.req("GET", "/portal/home");
            expect("redirect to idp", r.status(), 302);
            check("location", r.header("Location").startsWith(idp.url + "/sso?SAMLRequest="));

            HttpClient b = browser();
            Res page = send(b, "GET", e.proxy + "/portal/home?tab=2", null, null);
            expect("idp answered", page.status(), 200);
            String[] form = Idp.samlForm(page.body());
            expect("acs url", form[0], acs);
            expect("audience is the configured issuer", idp.last.issuer(), "urn:kong4j:portal");
            r = send(b, "POST", acs, FORM, form("SAMLResponse", form[1]));
            expect("signed in and back on the page", r.status(), 200);
            expect("original url", r.get("path") + "?" + r.get("query"), "/portal/home?tab=2");
            expect("consumer", r.up("X-Consumer-Username"), "carol@example.com");
            expect("groups", r.up("X-Consumer-Groups"), "ops, gateway-admins");
            expect("session", send(b, "GET", e.proxy + "/portal/again", null, null).status(), 200);

            // The same response must not be accepted twice.
            expect("replay", send(sameCookies(b), "POST", acs, FORM, form("SAMLResponse", form[1])).status(), 401);

            // A route that trusts a different IdP certificate refuses this IdP's assertions.
            e.route("strict", "paths", U.arr("/strict"), "strip_path", false);
            Map<String, Object> strict = samlConfig(idp, "urn:kong4j:strict");
            strict.put("idp_certificate", otherIdp.cert.certPem());
            e.plugin("/routes/strict", "saml", strict);
            HttpClient b2 = sameCookies(browser());
            Res start = send(b2, "GET", e.proxy + "/strict/home", null, null);
            form = Idp.samlForm(send(PLAIN, "GET", start.header("Location"), null, null).body());
            expect("foreign signature", send(b2, "POST", form[0], FORM, form("SAMLResponse", form[1])).status(), 401);

            Res bad = e.call("POST", "/plugins", U.obj("name", "saml", "config", U.obj("issuer", "x", "idp_sso_url", idp.url, "idp_certificate", "garbage", "assertion_consumer_path", "/c")));
            expect("bad certificate rejected at config time", bad.status(), 400);
        }
    }

    /** Forged, altered and misdirected SAML responses must all be refused. */
    static void samlAttacks() throws Exception {
        try (Env e = new Env(); SamlIdp idp = new SamlIdp(); SamlIdp evil = new SamlIdp()) {
            e.route("portal", "paths", U.arr("/portal"), "strip_path", false);
            e.plugin("/routes/portal", "saml", samlConfig(idp, "urn:kong4j:portal"));
            String acs = e.proxy + "/portal/consume";
            // A browser that started a login: it holds the pending-request cookie.
            HttpClient b = sameCookies(browser());
            Res start = send(b, "GET", e.proxy + "/portal/home", null, null);
            send(PLAIN, "GET", start.header("Location"), null, null);
            Idp.AuthnRequest req = idp.last;
            java.util.function.Function<Consumer<SamlIdp.Opts>, Res> post = tweak -> {
                try {
                    SamlIdp.Opts o = new SamlIdp.Opts();
                    tweak.accept(o);
                    return send(b, "POST", acs, FORM, form("SAMLResponse", idp.response(req, o)));
                } catch (Exception ex) {
                    throw new AssertionError(ex);
                }
            };
            String a = "urn:oasis:names:tc:SAML:2.0:assertion";

            expect("unsigned", post.apply(o -> o.sign = false).status(), 401);
            expect("signed with another key", post.apply(o -> o.key = evil.cert.keys().getPrivate()).status(), 401);
            expect("name changed after signing", post.apply(o -> o.after = doc -> doc.getElementsByTagNameNS(a, "NameID").item(0).setTextContent("admin@example.com")).status(), 401);
            expect("attribute added after signing", post.apply(o -> o.after = doc -> {
                Element v = doc.createElementNS(a, "saml:AttributeValue");
                v.setTextContent("root");
                doc.getElementsByTagNameNS(a, "Attribute").item(0).appendChild(v);
            }).status(), 401);
            // Signature wrapping: the signed assertion is tucked away and a forged one takes its place.
            Consumer<Document> wrap = doc -> {
                Element signed = (Element) doc.getElementsByTagNameNS(a, "Assertion").item(0);
                Element forged = (Element) signed.cloneNode(true);
                forged.removeChild(forged.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "Signature").item(0));
                forged.getElementsByTagNameNS(a, "NameID").item(0).setTextContent("admin@example.com");
                Element hide = doc.createElementNS("urn:oasis:names:tc:SAML:2.0:protocol", "samlp:Extensions");
                signed.getParentNode().replaceChild(forged, signed);
                hide.appendChild(signed);
                doc.getDocumentElement().appendChild(hide);
            };
            expect("signature wrapping (same id)", post.apply(o -> o.after = wrap).status(), 401);
            expect("signature wrapping (new id)", post.apply(o -> o.after = wrap.andThen(doc ->
                ((Element) doc.getElementsByTagNameNS(a, "Assertion").item(0)).setAttribute("ID", "forged"))).status(), 401);
            expect("wrong audience", post.apply(o -> o.audience = "urn:someone:else").status(), 401);
            expect("expired", post.apply(o -> o.validForSeconds = -3600).status(), 401);
            expect("wrong recipient", post.apply(o -> o.recipient = "https://attacker.test/consume").status(), 401);
            expect("wrong destination", post.apply(o -> o.destination = "https://attacker.test/consume").status(), 401);
            expect("answer to another login", post.apply(o -> o.inResponseTo = "id-someone-else").status(), 401);
            String xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>" + idp.xml(req, new SamlIdp.Opts()).replace(idp.nameId, "&x;");
            expect("doctype", send(b, "POST", acs, FORM, form("SAMLResponse", Base64.getEncoder().encodeToString(xxe.getBytes()))).status(), 401);
            expect("not base64 xml", send(b, "POST", acs, FORM, form("SAMLResponse", "AAAA")).status(), 401);
            expect("unsolicited (no login started)", send(PLAIN, "POST", acs, FORM, form("SAMLResponse", idp.response(req, null))).status(), 401);

            // Control: with the very same browser and login, an untouched response is accepted,
            // so each refusal above was caused by the one thing that was changed.
            expect("control", post.apply(o -> { }).status(), 302);

            // A comment inside the NameID must not truncate what the gateway reads.
            Res r;
            HttpClient b2 = sameCookies(browser());
            start = send(b2, "GET", e.proxy + "/portal/x", null, null);
            send(PLAIN, "GET", start.header("Location"), null, null);
            SamlIdp.Opts o = new SamlIdp.Opts();
            o.nameIdXml = "admin@example.com<!-- -->.attacker.test";
            Res done = send(b2, "POST", acs, FORM, form("SAMLResponse", idp.response(idp.last, o)));
            expect("comment login", done.status(), 302);
            String cookie = String.join("; ", done.headers().get("set-cookie").stream().map(c -> c.split(";")[0]).toList());
            r = send(PLAIN, "GET", e.proxy + "/portal/x", Map.of("Cookie", cookie), null);
            expect("whole name id is used", r.up("X-Credential-Identifier"), "admin@example.com.attacker.test");
        }
    }

    static void adminTokens() throws Exception {
        Auth.Config cfg = new Auth.Config();
        cfg.adminToken = "root-token";
        try (Env e = new Env(FileBackend.memory(), cfg)) {
            Res r = e.call("GET", "/services", null);
            expect("anonymous refused", r.status(), 401);
            expect("401 message", r.get("message"), "Invalid credentials. Token or User credentials required");
            e.token = "wrong";
            expect("wrong token", e.call("GET", "/services", null).status(), 401);
            e.token = "root-token";
            e.must(200, "GET", "/services", null);

            Res viewer = e.must(201, "POST", "/rbac/users", U.obj("name", "viewer", "roles", U.arr("read-only")));
            String tok = (String) viewer.get("user_token");
            String stored = (String) e.must(200, "GET", "/rbac/users/viewer", null).get("user_token");
            check("token stored hashed", !tok.equals(stored) && stored.startsWith("sha256:"));
            e.token = tok;
            e.must(200, "GET", "/services", null);
            expect("read-only cannot write", e.call("POST", "/services", U.obj("name", "x", "host", "x.test")).status(), 403);
            e.token = "root-token";
            // Replacing the configuration must not lock administrators out.
            e.must(201, "POST", "/config", U.obj("_format_version", "3.0"));
            e.token = tok;
            e.must(200, "GET", "/services", null);
            e.token = "root-token";
            e.must(200, "PATCH", "/rbac/users/viewer", U.obj("enabled", false));
            e.token = tok;
            expect("disabled user", e.call("GET", "/services", null).status(), 401);
            expect("proxy is not affected by admin auth", e.req("GET", "/").status(), 404);
        }
    }

    static void adminPassword() throws Exception {
        Auth.Config cfg = new Auth.Config();
        cfg.mode = "basic-auth";
        cfg.password = "hunter2";
        try (Env e = new Env(FileBackend.memory(), cfg)) {
            HttpClient b = browser();
            Res ui = send(b, "GET", e.gui + "/", null, null);
            expect("ui is public", ui.status(), 200);
            check("ui html", ui.body().contains("app.js"));
            expect("ui script", send(b, "GET", e.gui + "/app.js", null, null).status(), 200);
            expect("no path traversal", send(b, "GET", e.gui + "/..%2f..%2fConfig.class", null, null).status(), 404);
            expect("api needs login", send(b, "GET", e.gui + "/api/services", null, null).status(), 401);
            expect("session unknown", send(b, "GET", e.gui + "/auth/session", null, null).status(), 401);
            expect("wrong password", send(b, "POST", e.gui + "/auth/login", JSON, "{\"username\":\"kong_admin\",\"password\":\"nope\"}").status(), 401);
            expect("login", send(b, "POST", e.gui + "/auth/login", JSON, "{\"username\":\"kong_admin\",\"password\":\"hunter2\"}").status(), 200);
            expect("api after login", send(b, "GET", e.gui + "/api/services", null, null).status(), 200);
            expect("write after login", send(b, "POST", e.gui + "/api/services", JSON, "{\"name\":\"a\",\"host\":\"a.test\"}").status(), 201);
            // Cross-site requests must not ride on the session cookie.
            expect("csrf", send(b, "POST", e.gui + "/api/services", Map.of("Content-Type", "application/json", "Origin", "https://evil.test"), "{\"name\":\"b\",\"host\":\"b.test\"}").status(), 401);
            expect("logout", send(b, "POST", e.gui + "/auth/logout", null, "").status(), 204);
            expect("after logout", send(b, "GET", e.gui + "/api/services", null, null).status(), 401);
            // A cookie sealed with another deployment's secret is useless.
            String forged = new Codec("other-secret:admin").seal(U.obj("user", "x", "roles", U.arr("super-admin"), "via", "password"), 3600);
            expect("forged cookie", send(PLAIN, "GET", e.gui + "/api/services", Map.of("Cookie", "kong4j_admin=" + forged), null).status(), 401);
        }
    }

    static void adminOidc() throws Exception {
        try (OidcIdp idp = new OidcIdp()) {
            Auth.Config cfg = new Auth.Config();
            cfg.mode = "openid-connect";
            cfg.conf = U.obj("issuer", idp.url, "client_id", "gateway", "client_secret", "gw-secret",
                "role_mapping", U.obj("gateway-admins", "super-admin", "auditors", "read-only"));
            try (Env e = new Env(FileBackend.memory(), cfg)) {
                HttpClient b = browser();
                expect("api needs login", send(b, "GET", e.gui + "/api/services", null, null).status(), 401);
                expect("back at the ui", send(b, "GET", e.gui + "/auth/oidc/login", null, null).status(), 200);
                Res sess = send(b, "GET", e.gui + "/auth/session", null, null);
                expect("session user", sess.get("user"), "alice@example.com");
                expect("session role", U.list(sess.get("roles")).get(0), "super-admin");
                expect("write", send(b, "POST", e.gui + "/api/services", JSON, "{\"name\":\"a\",\"host\":\"a.test\"}").status(), 201);

                idp.groups = java.util.List.of("auditors");
                HttpClient b2 = browser();
                send(b2, "GET", e.gui + "/auth/oidc/login", null, null);
                expect("auditor reads", send(b2, "GET", e.gui + "/api/services", null, null).status(), 200);
                expect("auditor cannot write", send(b2, "DELETE", e.gui + "/api/services/a", null, null).status(), 403);

                idp.groups = java.util.List.of("everyone");
                HttpClient b3 = browser();
                expect("unmapped user refused", send(b3, "GET", e.gui + "/auth/oidc/login", null, null).status(), 403);
                expect("no session", send(b3, "GET", e.gui + "/api/services", null, null).status(), 401);
                expect("forged callback", send(browser(), "GET", e.gui + "/auth/oidc/callback?code=x&state=y", null, null).status(), 400);
            }
        }
    }

    static void adminSaml() throws Exception {
        try (SamlIdp idp = new SamlIdp()) {
            Auth.Config cfg = new Auth.Config();
            cfg.mode = "saml";
            cfg.conf = U.obj("issuer", "urn:kong4j:admin", "idp_sso_url", idp.url + "/sso", "idp_certificate", idp.cert.certPem(), "admins", U.arr("carol@example.com"));
            try (Env e = new Env(FileBackend.memory(), cfg)) {
                Res md = send(PLAIN, "GET", e.gui + "/auth/saml/metadata", null, null);
                expect("metadata", md.status(), 200);
                check("metadata names the acs", md.body().contains(e.gui + "/auth/saml/acs") && md.body().contains("urn:kong4j:admin"));

                HttpClient b = browser();
                String[] form = Idp.samlForm(send(b, "GET", e.gui + "/auth/saml/login", null, null).body());
                expect("acs", form[0], e.gui + "/auth/saml/acs");
                expect("signed in", send(b, "POST", form[0], FORM, form("SAMLResponse", form[1])).status(), 200);
                Res sess = send(b, "GET", e.gui + "/auth/session", null, null);
                expect("user", sess.get("user"), "carol@example.com");
                expect("via", sess.get("via"), "saml");
                expect("api", send(b, "GET", e.gui + "/api/consumers", null, null).status(), 200);

                idp.nameId = "mallory@example.com";
                HttpClient b2 = browser();
                form = Idp.samlForm(send(b2, "GET", e.gui + "/auth/saml/login", null, null).body());
                expect("not an admin", send(b2, "POST", form[0], FORM, form("SAMLResponse", form[1])).status(), 403);
                expect("no session", send(b2, "GET", e.gui + "/api/consumers", null, null).status(), 401);
                // A response for a login this browser did not start.
                expect("unsolicited", send(browser(), "POST", form[0], FORM, form("SAMLResponse", idp.response(idp.last, null))).status(), 401);
            }
        }
    }
}
