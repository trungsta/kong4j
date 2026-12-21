package kong4j.admin;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import kong4j.dao.ApiError;
import kong4j.plugins.SamlForm;
import kong4j.sso.Codec;
import kong4j.sso.Jwt;
import kong4j.sso.Oidc;
import kong4j.sso.Saml;
import kong4j.store.Db;
import kong4j.util.Json;
import kong4j.util.U;

/** Guards the Admin API and implements the admin UI's sign-in flows. */
public final class Auth {
    /** Who may use the Admin API and the admin UI. */
    public static final class Config {
        /** How people sign in to the UI: "", "basic-auth", "openid-connect" or "saml" (Kong's admin_gui_auth). */
        public String mode = "";
        /** The mode's settings (Kong's admin_gui_auth_conf). */
        public Map<String, Object> conf = new LinkedHashMap<>();
        /** A static super-admin token for automation, sent in the Kong-Admin-Token header. */
        public String adminToken = "";
        /** The password of the built-in "kong_admin" user. */
        public String password = "";
        /** The externally visible base URL of the admin UI. */
        public String guiUrl = "";
        public Supplier<String> secret = () -> "";
        public long sessionTtlSeconds = 12 * 3600;
    }

    /** An authenticated administrator. */
    public record Identity(String user, List<String> roles, String via) {
        Map<String, Object> toMap() { return U.obj("user", user, "roles", new ArrayList<Object>(roles), "via", via); }

        boolean can(String method) {
            boolean read = method.equals("GET") || method.equals("HEAD");
            return roles.contains("super-admin") || (read && roles.contains("read-only"));
        }
    }

    private static final String SESSION = "kong4j_admin", FLOW = "kong4j_login";
    private static final Identity OPEN = new Identity("anonymous", List.of("super-admin"), "off");

    private final Config cfg;
    private final Db db;
    private volatile Codec codec;
    private Saml saml;

    public Auth(Config cfg, Db db) {
        this.cfg = cfg;
        this.db = db;
        switch (cfg.mode) {
            case "", "basic-auth" -> { }
            case "openid-connect" -> {
                if (str("issuer").isEmpty() || str("client_id").isEmpty()) throw new IllegalArgumentException("admin_gui_auth_conf needs issuer and client_id for openid-connect");
            }
            case "saml" -> {
                try {
                    samlSp("http://placeholder.invalid");
                } catch (Exception e) {
                    throw new IllegalArgumentException("admin_gui_auth_conf for saml: " + e.getMessage());
                }
            }
            default -> throw new IllegalArgumentException("unsupported admin_gui_auth " + cfg.mode);
        }
        if (cfg.mode.equals("basic-auth") && cfg.password.isEmpty()) throw new IllegalArgumentException("admin_gui_auth = basic-auth needs a password (KONG_PASSWORD)");
    }

    /** Whether the Admin API requires credentials. */
    public boolean enabled() { return !cfg.mode.isEmpty() || !cfg.adminToken.isEmpty(); }

    public static String hashToken(String tok) { return "sha256:" + U.sha256Hex(tok); }

    private Codec sealer() {
        Codec c = codec;
        if (c == null) codec = c = new Codec(cfg.secret.get() + ":admin");
        return c;
    }

    private String str(String k) {
        Object v = cfg.conf.get(k);
        if (v instanceof String s) return s;
        List<String> l = U.strings(v);
        return l.isEmpty() ? "" : l.get(0);
    }

    private List<String> list(String k, String... def) {
        Object v = cfg.conf.get(k);
        if (v instanceof String s) return List.of(s.replace(",", " ").trim().split("\\s+"));
        if (v instanceof List<?>) return U.strings(v);
        return List.of(def);
    }

    /** Decides what an identity-provider user may do. Access is opt-in: a user who matches no rule is refused. */
    private List<String> roles(String user, List<String> groups) {
        for (String admin : list("admins")) if (admin.equalsIgnoreCase(user)) return List.of("super-admin");
        Set<String> set = new LinkedHashSet<>();
        Map<String, Object> mapping = U.map(cfg.conf.get("role_mapping"));
        if (mapping != null && groups != null) {
            for (String g : groups) {
                String role = U.strOr(mapping.get(g), "");
                if (role.equals("super-admin") || role.equals("read-only")) set.add(role);
            }
        }
        String def = str("default_role");
        if (set.isEmpty() && (def.equals("super-admin") || def.equals("read-only"))) set.add(def);
        return new ArrayList<>(set);
    }

    private Identity byToken(String tok) {
        if (!cfg.adminToken.isEmpty() && U.constantTimeEquals(tok, cfg.adminToken)) return new Identity("admin-token", List.of("super-admin"), "token");
        String hash = hashToken(tok);
        for (Map<String, Object> u : db.list("rbac_users")) {
            if (U.bool(u.get("enabled")) && U.constantTimeEquals(U.strOr(u.get("user_token"), ""), hash)) {
                return new Identity(U.strOr(u.get("name"), ""), U.strings(u.get("roles")), "token");
            }
        }
        return null;
    }

    private Identity byPassword(String user, String pass) {
        if (!cfg.password.isEmpty() && U.constantTimeEquals(user, "kong_admin") && U.constantTimeEquals(pass, cfg.password)) {
            return new Identity("kong_admin", List.of("super-admin"), "password");
        }
        Identity id = byToken(pass);
        return id != null && id.user().equals(user) ? id : null;
    }

    private static boolean sameOrigin(Req r) {
        String origin = r.headers.val("Origin");
        if (origin.isEmpty()) return true;
        try {
            return r.host().equals(URI.create(origin).getAuthority());
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The caller's identity, or null. */
    private Identity identify(Req r) {
        String tok = r.headers.val("Kong-Admin-Token");
        if (!tok.isEmpty()) return byToken(tok);
        String h = r.headers.val("Authorization");
        if (h.length() > 6 && h.regionMatches(true, 0, "basic ", 0, 6)) {
            try {
                String raw = new String(Base64.getDecoder().decode(h.substring(6).trim()), StandardCharsets.UTF_8);
                int i = raw.indexOf(':');
                return i < 0 ? null : byPassword(raw.substring(0, i), raw.substring(i + 1));
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        Map<String, Object> s = sealer().open(Codec.readCookie(r::cookie, SESSION));
        if (s == null) return null;
        // Cookies are ambient credentials: refuse cross-site writes.
        if (!r.get() && !sameOrigin(r)) return null;
        return new Identity(U.strOr(s.get("user"), ""), U.strings(s.get("roles")), U.strOr(s.get("via"), ""));
    }

    /** Checks an Admin API request; throws the 401 or 403 to answer with. */
    public Identity authorize(Req r) {
        if (!enabled()) return OPEN;
        Identity id = identify(r);
        if (id == null) throw ApiError.message(401, "Invalid credentials. Token or User credentials required");
        if (!id.can(r.method)) throw ApiError.message(403, id.user() + ", you do not have permissions to " + r.method.toLowerCase() + " this resource");
        return id;
    }

    private boolean secure(Req r) { return r.tls() || cfg.guiUrl.startsWith("https://"); }

    private String baseUrl(Req r) {
        if (!cfg.guiUrl.isEmpty()) return cfg.guiUrl.replaceAll("/+$", "");
        return (r.tls() ? "https" : "http") + "://" + r.host();
    }

    private void login(Req r, Identity id) {
        Codec.setCookie(r.out, SESSION, sealer().seal(id.toMap(), cfg.sessionTtlSeconds), Codec.CookieOpts.of(secure(r), (int) cfg.sessionTtlSeconds));
    }

    private static String html(String s) { return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;"); }

    private void page(Req r, int status, String title, String msg) throws IOException {
        r.send(status, "text/html; charset=utf-8", "<!doctype html><meta charset=\"utf-8\"><title>" + html(title) + "</title>"
            + "<body style=\"font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1rem;color:#1c2430\">"
            + "<h1 style=\"font-size:1.4rem\">" + html(title) + "</h1><p>" + html(msg) + "</p><p><a href=\"/\">Back to sign-in</a></p>");
    }

    private synchronized Saml samlSp(String base) throws Exception {
        if (saml == null) {
            String issuer = str("issuer").isEmpty() ? base + "/auth/saml/metadata" : str("issuer");
            Saml sp = Saml.create(new Saml.Config(issuer, base + "/auth/saml/acs", str("idp_sso_url"), str("idp_entity_id"), str("idp_certificate"),
                str("nameid_format"), str("request_signing_certificate"), str("request_signing_key")));
            if (str("issuer").isEmpty()) return sp;
            saml = sp;
        }
        return saml.forAcs(base + "/auth/saml/acs");
    }

    private void finish(Req r, String user, List<String> groups, String via) throws IOException {
        List<String> roles = roles(user, groups);
        if (user == null || user.isEmpty() || roles.isEmpty()) {
            page(r, 403, "No access", "You signed in as " + user + ", but that account has not been granted access to this gateway. "
                + "Ask an administrator to add you to admin_gui_auth_conf (admins or role_mapping).");
            return;
        }
        login(r, new Identity(user, roles, via));
        r.redirect(303, "/"); // 303 so that the POST from a SAML IdP becomes a GET
    }

    /** Serves /auth/*. */
    void serve(Req r, List<String> segs) throws Exception {
        r.out.set("Cache-Control", "no-store");
        Codec.CookieOpts flowOpts = Codec.CookieOpts.of(secure(r), 600).withPath("/auth");
        switch (String.join("/", segs)) {
            case "config" -> r.json(200, U.obj("mode", cfg.mode, "enabled", enabled(), "token", !cfg.adminToken.isEmpty() || db.count("rbac_users") > 0));
            case "session" -> {
                Identity id = enabled() ? identify(r) : OPEN;
                if (id == null) r.message(401, "Not signed in");
                else r.json(200, id.toMap());
            }
            case "login" -> {
                if (!r.method.equals("POST")) throw ApiError.message(405, "Method not allowed");
                if (!sameOrigin(r)) throw ApiError.message(403, "Forbidden");
                Map<String, Object> in;
                try {
                    in = Json.parseObject(new String(r.bytes(), StandardCharsets.UTF_8));
                } catch (RuntimeException e) {
                    in = Map.of();
                }
                Identity id = null;
                String token = U.strOr(in.get("token"), "");
                if (!token.isEmpty()) id = byToken(token);
                else if (cfg.mode.equals("basic-auth")) id = byPassword(U.strOr(in.get("username"), ""), U.strOr(in.get("password"), ""));
                if (id == null) {
                    Thread.sleep(400); // slow down guessing
                    throw ApiError.message(401, "Invalid credentials");
                }
                login(r, id);
                r.json(200, id.toMap());
            }
            case "logout" -> {
                Codec.clearCookie(r.out, SESSION, Codec.CookieOpts.of(secure(r), -1));
                if (r.method.equals("GET")) r.redirect(302, "/");
                else r.json(204, null);
            }
            case "oidc/login" -> {
                requireMode("openid-connect");
                Map<String, Object> flow = U.obj("s", Codec.randomToken(18), "n", Codec.randomToken(18), "v", Codec.randomToken(32));
                String redirect = str("redirect_uri").isEmpty() ? baseUrl(r) + "/auth/oidc/callback" : str("redirect_uri");
                String loc;
                try {
                    loc = Oidc.provider(str("issuer")).authCodeUrl(str("client_id"), redirect, list("scopes", "openid", "profile", "email"),
                        (String) flow.get("s"), (String) flow.get("n"), Codec.pkceChallenge((String) flow.get("v")), null);
                } catch (Exception e) {
                    page(r, 502, "Sign-in is unavailable", "The identity provider could not be reached: " + e.getMessage());
                    return;
                }
                Codec.setCookie(r.out, FLOW, sealer().seal(flow, 600), flowOpts);
                r.redirect(302, loc);
            }
            case "oidc/callback" -> {
                requireMode("openid-connect");
                if (r.param("error") != null) {
                    page(r, 401, "Sign-in failed", "The identity provider answered: " + r.param("error") + " " + U.strOr(r.param("error_description"), ""));
                    return;
                }
                Map<String, Object> flow = sealer().open(Codec.readCookie(r::cookie, FLOW));
                String state = r.param("state");
                if (flow == null || state == null || !U.constantTimeEquals(U.strOr(flow.get("s"), ""), state)) {
                    page(r, 400, "Sign-in failed", "The sign-in attempt expired or did not start in this browser. Please try again.");
                    return;
                }
                Codec.clearCookie(r.out, FLOW, flowOpts);
                String redirect = str("redirect_uri").isEmpty() ? baseUrl(r) + "/auth/oidc/callback" : str("redirect_uri");
                Oidc p = Oidc.provider(str("issuer"));
                Map<String, Object> claims;
                try {
                    Oidc.Tokens tok = p.exchange(str("client_id"), str("client_secret"), U.strOr(r.param("code"), ""), redirect, (String) flow.get("v"));
                    if (tok.id() == null) throw new Exception("the provider returned no id_token");
                    claims = p.verify(tok.id(), new Oidc.Verify(List.of(str("client_id")), 60, (String) flow.get("n")));
                } catch (Exception e) {
                    page(r, 401, "Sign-in failed", e.getMessage());
                    return;
                }
                String claim = str("admin_claim").isEmpty() ? "email" : str("admin_claim");
                String user = U.str(Jwt.claimAt(claims, List.of(claim.split("\\."))));
                if (user == null || user.isEmpty()) user = U.str(claims.get("preferred_username"));
                if (user == null || user.isEmpty()) user = U.str(claims.get("sub"));
                finish(r, user, Jwt.claimList(claims, list("authenticated_groups_claim", "groups")), "openid-connect");
            }
            case "saml/metadata" -> {
                requireMode("saml");
                r.send(200, "application/samlmetadata+xml", samlSp(baseUrl(r)).metadata());
            }
            case "saml/login" -> {
                requireMode("saml");
                Saml.Start start = samlSp(baseUrl(r)).start(Codec.randomToken(12));
                // The IdP posts back cross-site, so the cookie must be SameSite=None.
                Codec.setCookie(r.out, FLOW, sealer().seal(U.obj("i", start.requestId()), 600), flowOpts.withSameSite("None"));
                r.redirect(302, start.redirect());
            }
            case "saml/acs" -> {
                requireMode("saml");
                if (!r.method.equals("POST")) throw ApiError.notFound();
                Map<String, Object> flow = sealer().open(Codec.readCookie(r::cookie, FLOW));
                List<String> ids = flow == null ? List.of() : List.of(U.strOr(flow.get("i"), ""));
                Saml.Identity ident;
                try {
                    ident = samlSp(baseUrl(r)).finish(SamlForm.field(r.bytes(), "SAMLResponse"), ids);
                } catch (Saml.Rejected e) {
                    page(r, 401, "Sign-in failed", "The SAML response was rejected: " + e.getMessage());
                    return;
                }
                Codec.clearCookie(r.out, FLOW, flowOpts);
                String attr = str("groups_attribute").isEmpty() ? "groups" : str("groups_attribute");
                finish(r, ident.nameId(), ident.attributes().get(attr), "saml");
            }
            default -> throw ApiError.notFound();
        }
    }

    private void requireMode(String mode) {
        if (!cfg.mode.equals(mode)) throw ApiError.notFound();
    }
}
