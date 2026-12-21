package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import kong4j.dao.Dao;
import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Plugin;
import kong4j.schema.Field;
import kong4j.sso.Jwt;
import kong4j.util.Pem;
import kong4j.util.U;

final class AuthPlugins {
    private AuthPlugins() {}

    record KeyAuth(List<String> names, boolean hide, boolean inHeader, boolean inQuery, boolean preflight, String anonymous, String challenge) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            if (!preflight && c.method.equals("OPTIONS")) return;
            if (!anonymous.isEmpty() && c.authenticated()) return;
            String key = null, name = null;
            boolean header = false;
            for (String n : names) {
                if (inHeader && c.headers.get(n) != null && !c.headers.get(n).isEmpty()) { key = c.headers.get(n); name = n; header = true; break; }
                if (inQuery) {
                    String v = c.queryParam(n);
                    if (v != null && !v.isEmpty()) { key = v; name = n; break; }
                }
            }
            if (key == null) { Plugins.unauthorized(c, anonymous, 401, "No API key found in request", challenge); return; }
            Map<String, Object> cred = c.data.by("keyauth_credentials", "key", key);
            if (cred != null && U.dblOr(cred.get("ttl"), 0) > 0
                && System.currentTimeMillis() / 1000.0 > U.dblOr(cred.get("created_at"), 0) + U.dblOr(cred.get("ttl"), 0)) cred = null;
            Map<String, Object> consumer = cred == null ? null : c.data.entity("consumers", U.refId(cred.get("consumer")));
            if (consumer == null) { Plugins.unauthorized(c, anonymous, 401, "Unauthorized", challenge); return; }
            if (hide) {
                if (header) {
                    c.headers.del(name);
                } else {
                    c.query().remove(name);
                    c.saveQuery();
                }
            }
            c.authenticate(consumer, cred, U.id(cred));
        }
    }

    record BasicAuth(boolean hide, String anonymous, String challenge) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            if (!anonymous.isEmpty() && c.authenticated()) return;
            String hdr = c.headers.has("Proxy-Authorization") ? "Proxy-Authorization" : "Authorization";
            String v = c.headers.val(hdr);
            String user = null, pass = null;
            if (v.length() > 6 && v.regionMatches(true, 0, "basic ", 0, 6)) {
                try {
                    String raw = new String(Base64.getDecoder().decode(v.substring(6).trim()), StandardCharsets.UTF_8);
                    int i = raw.indexOf(':');
                    if (i >= 0) { user = raw.substring(0, i); pass = raw.substring(i + 1); }
                } catch (IllegalArgumentException bad) {
                    // not base64: treated as missing credentials
                }
            }
            Map<String, Object> cred = user == null ? null : c.data.by("basicauth_credentials", "username", user);
            if (cred == null) { Plugins.unauthorized(c, anonymous, 401, "Unauthorized", challenge); return; }
            String consumerId = U.refId(cred.get("consumer"));
            Map<String, Object> consumer = c.data.entity("consumers", consumerId);
            if (consumer == null || !U.constantTimeEquals(Dao.hashBasicPassword(consumerId, pass), U.strOr(cred.get("password"), ""))) {
                Plugins.unauthorized(c, anonymous, 401, "Unauthorized", challenge);
                return;
            }
            if (hide) c.headers.del(hdr);
            c.authenticate(consumer, cred, user);
        }
    }

    record JwtAuth(List<String> uriParams, List<String> cookies, List<String> headers, String keyClaim, boolean secretB64, boolean preflight,
                   boolean verifyExp, boolean verifyNbf, double maxExp, String anonymous) implements Plugin.Accesser {
        private String token(Ctx c) {
            for (String h : headers) {
                String v = c.headers.val(h);
                if (v.isEmpty()) continue;
                if (v.length() > 7 && v.regionMatches(true, 0, "bearer ", 0, 7)) return v.substring(7).trim();
                if (v.chars().filter(ch -> ch == '.').count() == 2) return v;
            }
            for (String n : uriParams) {
                String v = c.queryParam(n);
                if (v != null && !v.isEmpty()) return v;
            }
            for (String n : cookies) {
                String v = c.cookie(n);
                if (v != null && !v.isEmpty()) return v;
            }
            return null;
        }

        private void fail(Ctx c, Object body) {
            if (!anonymous.isEmpty()) Plugins.unauthorized(c, anonymous, 401, "", "");
            else c.exit(401, body).header("WWW-Authenticate", "Bearer");
        }

        @Override
        public void access(Ctx c) {
            if (!preflight && c.method.equals("OPTIONS")) return;
            if (!anonymous.isEmpty() && c.authenticated()) return;
            String raw = token(c);
            if (raw == null) { fail(c, "Unauthorized"); return; }
            Jwt tok;
            try {
                tok = Jwt.parse(raw);
            } catch (Jwt.Invalid e) {
                fail(c, "Bad token; " + e.getMessage());
                return;
            }
            String key = U.str(tok.claims.get(keyClaim));
            if (key == null) key = U.str(tok.header.get(keyClaim));
            if (key == null || key.isEmpty()) { fail(c, "No mandatory '" + keyClaim + "' in claims"); return; }
            Map<String, Object> cred = c.data.by("jwt_secrets", "key", key);
            if (cred == null) { fail(c, "No credentials found for given '" + keyClaim + "'"); return; }
            String alg = U.strOr(cred.get("algorithm"), "HS256");
            if (!alg.equals(tok.alg())) { fail(c, "Invalid algorithm"); return; }
            Object vkey;
            try {
                if (alg.startsWith("HS")) {
                    String secret = U.strOr(cred.get("secret"), "");
                    vkey = secretB64 ? Base64.getMimeDecoder().decode(secret.replace('-', '+').replace('_', '/')) : secret.getBytes(StandardCharsets.UTF_8);
                } else {
                    vkey = Pem.publicKey(U.strOr(cred.get("rsa_public_key"), ""));
                }
            } catch (Exception e) {
                fail(c, "Invalid key/secret");
                return;
            }
            try {
                tok.verify(vkey);
            } catch (Jwt.Invalid e) {
                fail(c, "Invalid signature");
                return;
            }
            double now = System.currentTimeMillis() / 1000.0;
            Map<String, Object> errs = new LinkedHashMap<>();
            Double exp = Jwt.numeric(tok.claims, "exp"), nbf = Jwt.numeric(tok.claims, "nbf");
            if (verifyExp) {
                if (exp == null) errs.put("exp", "must be a number");
                else if (now >= exp) errs.put("exp", "token expired");
            }
            if (verifyNbf) {
                if (nbf == null) errs.put("nbf", "must be a number");
                else if (now < nbf) errs.put("nbf", "token not valid yet");
            }
            if (!errs.isEmpty()) { fail(c, errs); return; }
            if (maxExp > 0 && (exp == null || exp - now > maxExp)) { fail(c, U.obj("exp", "exceeds maximum allowed expiration")); return; }
            Map<String, Object> consumer = c.data.entity("consumers", U.refId(cred.get("consumer")));
            if (consumer == null) { fail(c, "Could not find consumer for '" + keyClaim + "=" + key + "'"); return; }
            c.authenticate(consumer, cred, key);
        }
    }

    record Acl(Set<String> allow, Set<String> deny, boolean hideHeader, boolean useAuthenticated) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            List<String> groups;
            if (useAuthenticated && c.groups != null) {
                groups = c.groups;
            } else if (c.consumer != null) {
                groups = new ArrayList<>();
                for (Map<String, Object> a : c.data.allBy("acls", "consumer", U.id(c.consumer))) {
                    if (a.get("group") instanceof String g) groups.add(g);
                }
            } else if (c.groups != null) {
                groups = c.groups;
            } else {
                c.exit(401, "You cannot consume this service");
                return;
            }
            boolean ok = allow == null;
            for (String g : groups) {
                if (deny != null && deny.contains(g)) { c.exit(403, "You cannot consume this service"); return; }
                if (allow != null && allow.contains(g)) ok = true;
            }
            if (!ok) { c.exit(403, "You cannot consume this service"); return; }
            if (!hideHeader) c.headers.set("X-Consumer-Groups", String.join(", ", groups));
        }
    }

    static void register() {
        Plugin.register(new Plugin.Def("key-auth", 1250).noConsumer().fields(
            strArr("key_names", "apikey"), bool("hide_credentials", false), str("anonymous"), bool("key_in_header", true), bool("key_in_query", true),
            bool("key_in_body", false), bool("run_on_preflight", true), str("realm")
        ).validate(cfg -> U.bool(cfg.get("key_in_body")) ? U.obj("key_in_body", "reading the key from the request body is not supported") : null)
            .factory((e, cfg) -> new KeyAuth(cfg.strings("key_names"), cfg.bool("hide_credentials"), cfg.bool("key_in_header"), cfg.bool("key_in_query"),
                cfg.bool("run_on_preflight"), cfg.str("anonymous"), Plugins.realm("Key", cfg.str("realm")))));

        Plugin.register(new Plugin.Def("basic-auth", 1100).noConsumer().fields(str("anonymous"), bool("hide_credentials", false), str("realm").def("service"))
            .factory((e, cfg) -> new BasicAuth(cfg.bool("hide_credentials"), cfg.str("anonymous"), Plugins.realm("Basic", cfg.str("realm")))));

        Plugin.register(new Plugin.Def("jwt", 1450).noConsumer().fields(
            strSet("uri_param_names", "jwt"), new Field("cookie_names", SET).of(new Field(null, STRING)).def(List.of()), strSet("header_names", "authorization"),
            str("key_claim_name").def("iss"), bool("secret_is_base64", false),
            new Field("claims_to_verify", SET).of(new Field(null, STRING).oneOf("exp", "nbf")),
            str("anonymous"), bool("run_on_preflight", true), num("maximum_expiration").def(0).between(0, 31536000), str("realm")
        ).factory((e, cfg) -> {
            List<String> verify = cfg.strings("claims_to_verify");
            return new JwtAuth(cfg.strings("uri_param_names"), cfg.strings("cookie_names"), cfg.strings("header_names"), cfg.str("key_claim_name"),
                cfg.bool("secret_is_base64"), cfg.bool("run_on_preflight"), verify.contains("exp"), verify.contains("nbf"), cfg.dbl("maximum_expiration"), cfg.str("anonymous"));
        }));

        Plugin.register(new Plugin.Def("acl", 950).fields(strArr("allow"), strArr("deny"), bool("hide_groups_header", false), bool("always_use_authenticated_groups", false))
            .validate(cfg -> {
                Cfg c = new Cfg(cfg);
                return c.strings("allow").isEmpty() == c.strings("deny").isEmpty()
                    ? U.obj("@entity", U.arr("exactly one of these fields must be non-empty: 'allow', 'deny'")) : null;
            })
            .factory((e, cfg) -> new Acl(Plugins.set(cfg.strings("allow")), Plugins.set(cfg.strings("deny")), cfg.bool("hide_groups_header"), cfg.bool("always_use_authenticated_groups"))));
    }
}
