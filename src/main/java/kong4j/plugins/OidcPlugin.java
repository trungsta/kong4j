package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Exit;
import kong4j.plugin.Plugin;
import kong4j.schema.Field;
import kong4j.sso.Codec;
import kong4j.sso.Jwt;
import kong4j.sso.Oidc;
import kong4j.util.Json;
import kong4j.util.U;

/** The openid-connect plugin: bearer tokens, introspection, credential grants and the browser login flow. */
final class OidcPlugin implements Plugin.Accesser {
    private static final String[] METHODS = {"password", "client_credentials", "authorization_code", "bearer", "introspection", "refresh_token", "session"};

    /** A validated identity: claims plus the tokens to pass upstream. */
    private record Session(Map<String, Object> claims, String access, String id, String refresh, long exp) {
        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("c", claims);
            if (access != null) m.put("a", access);
            if (id != null) m.put("i", id);
            if (refresh != null) m.put("r", refresh);
            m.put("x", (double) exp);
            return m;
        }

        static Session from(Map<String, Object> m) {
            Map<String, Object> claims = U.map(m.get("c"));
            return new Session(claims == null ? new LinkedHashMap<>() : claims, U.str(m.get("a")), U.str(m.get("i")), U.str(m.get("r")), (long) U.dblOr(m.get("x"), 0));
        }
    }

    private record Cached(Session session, long exp) {}

    private final Oidc provider;
    private final String clientId, clientSecret, redirectUri, anonymous, cookieName, stateCookie, sessionSecret, loginAction, loginRedirect, logoutSuffix,
        logoutRedirect, upAccessHeader, upIdHeader, introspectEndpoint, unauthorizedMsg, forbiddenMsg;
    private final List<String> scopes, audienceRequired, scopesRequired, groupsRequired, scopesClaim, audienceClaim, groupsClaim, consumerClaim, credentialClaim,
        authGroupsClaim, consumerBy, upClaims, upNames;
    private final Set<String> methods;
    private final boolean consumerOptional, hideCredentials;
    private final double leeway;
    private final long sessionTtl;
    private final Map<String, String> authArgs = new HashMap<>();
    private final ConcurrentHashMap<String, Cached> cache = new ConcurrentHashMap<>();
    private volatile Codec codec;

    private OidcPlugin(Cfg cfg) {
        provider = Oidc.provider(cfg.str("issuer"));
        clientId = cfg.first("client_id");
        clientSecret = cfg.first("client_secret");
        redirectUri = cfg.first("redirect_uri");
        scopes = cfg.strings("scopes");
        methods = new HashSet<>(cfg.strings("auth_methods"));
        audienceRequired = cfg.strings("audience_required");
        scopesRequired = cfg.strings("scopes_required");
        groupsRequired = cfg.strings("groups_required");
        scopesClaim = cfg.strings("scopes_claim");
        audienceClaim = cfg.strings("audience_claim");
        groupsClaim = cfg.strings("groups_claim");
        consumerClaim = cfg.strings("consumer_claim");
        credentialClaim = cfg.strings("credential_claim");
        authGroupsClaim = cfg.strings("authenticated_groups_claim");
        consumerBy = cfg.strings("consumer_by");
        consumerOptional = cfg.bool("consumer_optional");
        hideCredentials = cfg.bool("hide_credentials");
        anonymous = cfg.str("anonymous");
        leeway = cfg.dbl("leeway");
        cookieName = cfg.str("session_cookie_name");
        stateCookie = cfg.str("authorization_cookie_name");
        sessionSecret = cfg.str("session_secret");
        sessionTtl = (long) cfg.dbl("session_absolute_timeout");
        loginAction = cfg.str("login_action");
        loginRedirect = cfg.first("login_redirect_uri");
        logoutSuffix = cfg.str("logout_uri_suffix");
        logoutRedirect = cfg.first("logout_redirect_uri");
        upAccessHeader = cfg.str("upstream_access_token_header");
        upIdHeader = cfg.str("upstream_id_token_header");
        upClaims = cfg.strings("upstream_headers_claims");
        upNames = cfg.strings("upstream_headers_names");
        introspectEndpoint = cfg.str("introspection_endpoint");
        unauthorizedMsg = cfg.str("unauthorized_error_message");
        forbiddenMsg = cfg.str("forbidden_error_message");
        if (clientId.isEmpty()) methods.removeAll(List.of("authorization_code", "password", "introspection", "refresh_token")); // only token validation is possible
        List<String> names = cfg.strings("authorization_query_args_names"), values = cfg.strings("authorization_query_args_values");
        for (int i = 0; i < names.size() && i < values.size(); i++) authArgs.put(names.get(i), values.get(i));
    }

    private Codec sealer() {
        Codec c = codec;
        if (c == null) codec = c = new Codec(sessionSecret.isEmpty() ? Plugins.nodeSecret.get() + ":oidc:" + clientId : sessionSecret);
        return c;
    }

    /** Kong's "required" semantics: entries are alternatives; inside an entry, space separated values must all be present. */
    private static boolean satisfies(List<String> required, List<String> have) {
        if (required.isEmpty()) return true;
        Set<String> set = have == null ? Set.of() : new HashSet<>(have);
        for (String alt : required) {
            boolean ok = true;
            for (String want : alt.trim().split("\\s+")) ok &= set.contains(want);
            if (ok) return true;
        }
        return false;
    }

    private Session cached(String key) {
        Cached ca = cache.get(key);
        if (ca == null) return null;
        if (System.currentTimeMillis() / 1000 < ca.exp) return ca.session;
        cache.remove(key);
        return null;
    }

    private void remember(String key, Session s, long exp) {
        if (cache.size() > 50_000) cache.clear();
        cache.put(key, new Cached(s, exp));
    }

    private static long now() { return System.currentTimeMillis() / 1000; }

    private static long expOf(Map<String, Object> claims, long fallbackSeconds) {
        Double exp = Jwt.numeric(claims, "exp");
        return exp != null ? exp.longValue() : now() + fallbackSeconds;
    }

    private static boolean looksLikeJwt(String tok) { return tok.chars().filter(ch -> ch == '.').count() == 2; }

    /** Validates an access token: locally when it is a JWT signed by the provider, by introspection otherwise. */
    private Session bearer(String tok) {
        String key = "b:" + U.sha256Hex(tok);
        Session s = cached(key);
        if (s != null) return s;
        if (methods.contains("bearer") && looksLikeJwt(tok)) {
            try {
                Map<String, Object> claims = provider.verify(tok, Oidc.Verify.plain(leeway));
                s = new Session(claims, tok, null, null, expOf(claims, 60));
                remember(key, s, Math.min(s.exp, now() + 300));
                return s;
            } catch (Exception notValid) {
                // fall through to introspection
            }
        }
        if (methods.contains("introspection")) {
            try {
                Map<String, Object> claims = provider.introspect(introspectEndpoint, clientId, clientSecret, tok);
                s = new Session(claims, tok, null, null, expOf(claims, 60));
                remember(key, s, Math.min(s.exp, now() + 30));
                return s;
            } catch (Exception notActive) {
                // not authenticated
            }
        }
        return null;
    }

    /** Turns a token response into a session, verifying what it can. */
    private Session fromTokens(Oidc.Tokens t, String audience, String nonce, boolean requireId) throws Exception {
        Map<String, Object> claims = new LinkedHashMap<>();
        if (t.access() != null && looksLikeJwt(t.access())) {
            try {
                claims.putAll(provider.verify(t.access(), Oidc.Verify.plain(leeway)));
            } catch (Exception opaque) {
                // the access token is not a JWT we can verify; rely on the ID token
            }
        }
        if (t.id() != null && !t.id().isEmpty()) {
            Object accessExp = claims.get("exp");
            claims.putAll(provider.verify(t.id(), new Oidc.Verify(List.of(audience), leeway, nonce)));
            if (accessExp != null) claims.put("exp", accessExp);
        } else if (requireId) {
            throw new Exception("the provider returned no id_token");
        }
        long exp = t.expiresIn() > 0 ? now() + (long) t.expiresIn() : expOf(claims, 300);
        return new Session(claims, t.access(), t.id(), t.refresh(), exp);
    }

    private Codec.CookieOpts cookies(Ctx c, int maxAge) { return Codec.CookieOpts.of(c.scheme.equals("https"), maxAge); }

    private void saveSession(Ctx c, Session s) {
        if (methods.contains("session")) Codec.setCookie(c.responseHeaders, cookieName, sealer().seal(s.toMap(), sessionTtl), cookies(c, (int) sessionTtl));
    }

    private static void setTokenHeader(Ctx c, String spec, String token) {
        if (spec.isEmpty() || token == null || token.isEmpty()) return;
        int i = spec.indexOf(':');
        String name = i < 0 ? spec : spec.substring(0, i);
        c.headers.set(name, i >= 0 && spec.substring(i + 1).equalsIgnoreCase("bearer") ? "Bearer " + token : token);
    }

    @Override
    public void access(Ctx c) throws Exception {
        if (!anonymous.isEmpty() && c.authenticated()) return;
        String self = c.scheme + "://" + c.host + c.path;

        if (!logoutSuffix.isEmpty() && c.path.endsWith(logoutSuffix)) {
            Exit e = c.exit(204, null);
            Codec.clearCookie(e.headers, cookieName, cookies(c, -1));
            String target = logoutRedirect.isEmpty() ? provider.endSessionUrl() : logoutRedirect;
            if (target != null && !target.isEmpty()) {
                e.status = 302;
                e.headers.set("Location", target);
            }
            return;
        }

        Session sess = null;
        boolean credentialsInHeader = false;

        // 1. An existing session.
        if (methods.contains("session")) {
            Map<String, Object> raw = sealer().open(Codec.readCookie(c::cookie, cookieName));
            if (raw != null) {
                Session sd = Session.from(raw);
                if (sd.exp == 0 || now() < sd.exp) {
                    sess = sd;
                } else if (sd.refresh != null && methods.contains("refresh_token")) {
                    try {
                        Map<String, String> form = new LinkedHashMap<>();
                        form.put("grant_type", "refresh_token");
                        form.put("refresh_token", sd.refresh);
                        Oidc.Tokens t = provider.token(clientId, clientSecret, form);
                        Session ns = fromTokens(t, clientId, null, false);
                        sess = new Session(ns.claims.isEmpty() ? sd.claims : ns.claims, ns.access, ns.id, ns.refresh == null ? sd.refresh : ns.refresh, ns.exp);
                        saveSession(c, sess);
                    } catch (Exception expired) {
                        // the visitor has to sign in again
                    }
                }
            }
        }

        // 2. A bearer token.
        if (sess == null && (methods.contains("bearer") || methods.contains("introspection"))) {
            String tok = c.bearerToken();
            if (tok != null) credentialsInHeader = true;
            else tok = c.queryParam("access_token");
            if (tok != null && !tok.isEmpty()) sess = bearer(tok);
        }

        // 3. Basic credentials exchanged at the token endpoint.
        String auth = c.headers.val("Authorization");
        if (sess == null && (methods.contains("client_credentials") || methods.contains("password")) && auth.length() > 6 && auth.regionMatches(true, 0, "basic ", 0, 6)) {
            credentialsInHeader = true;
            String key = "c:" + U.sha256Hex(auth);
            sess = cached(key);
            if (sess == null) {
                try {
                    String raw = new String(Base64.getDecoder().decode(auth.substring(6).trim()), StandardCharsets.UTF_8);
                    int i = raw.indexOf(':');
                    String user = i < 0 ? raw : raw.substring(0, i), pass = i < 0 ? "" : raw.substring(i + 1);
                    Oidc.Tokens t = null;
                    String tokenClient = clientId;
                    if (methods.contains("client_credentials")) {
                        try {
                            Map<String, String> form = new LinkedHashMap<>();
                            form.put("grant_type", "client_credentials");
                            form.put("scope", String.join(" ", scopes));
                            t = provider.token(user, pass, form);
                            tokenClient = user; // the caller is the client, so its ID token is issued to it, not to this plugin
                        } catch (Exception tryPassword) {
                            t = null;
                        }
                    }
                    if (t == null && methods.contains("password")) {
                        Map<String, String> form = new LinkedHashMap<>();
                        form.put("grant_type", "password");
                        form.put("username", user);
                        form.put("password", pass);
                        form.put("scope", String.join(" ", scopes));
                        t = provider.token(clientId, clientSecret, form);
                    }
                    if (t != null) {
                        Session ns = fromTokens(t, tokenClient, null, false);
                        if (ns.claims.isEmpty()) ns.claims.put("sub", user);
                        sess = ns;
                        remember(key, ns, ns.exp);
                    }
                } catch (Exception refused) {
                    // not authenticated
                }
            }
        }

        // 4. The authorization code flow.
        if (sess == null && methods.contains("authorization_code")) {
            String redirect = redirectUri.isEmpty() ? self : redirectUri;
            String code = c.queryParam("code"), state = c.queryParam("state");
            if (code != null && state != null) {
                Map<String, Object> st = sealer().open(Codec.readCookie(c::cookie, stateCookie));
                if (st == null || !state.equals(st.get("s"))) {
                    c.exit(401, unauthorizedMsg);
                    return;
                }
                try {
                    sess = fromTokens(provider.exchange(clientId, clientSecret, code, redirect, U.str(st.get("v"))), clientId, U.str(st.get("n")), true);
                } catch (Exception e) {
                    c.exit(401, unauthorizedMsg);
                    return;
                }
                Codec.clearCookie(c.responseHeaders, stateCookie, cookies(c, -1));
                saveSession(c, sess);
                // Go back to where the visitor started. With login_action
                // "upstream" the callback request itself is proxied, unless the
                // original request carried query arguments the callback lost.
                String original = U.strOr(st.get("u"), ""), target = "";
                if (loginAction.equals("redirect")) {
                    target = loginRedirect.isEmpty() ? original : loginRedirect;
                } else if (methods.contains("session")) {
                    try {
                        URI u = URI.create(original);
                        if (!c.path.equals(u.getPath()) || u.getRawQuery() != null) target = original;
                    } catch (RuntimeException ignored) {
                        // keep proxying the callback
                    }
                }
                if (!target.isEmpty()) {
                    c.exit(302, null).header("Location", target);
                    return;
                }
                for (String k : List.of("code", "state", "session_state", "iss")) c.query().remove(k);
                c.saveQuery();
            } else if (c.method.equals("GET") || c.method.equals("HEAD")) {
                Map<String, Object> st = U.obj("s", Codec.randomToken(18), "n", Codec.randomToken(18), "v", Codec.randomToken(32), "u", c.scheme + "://" + c.host + c.requestUri());
                String loc;
                try {
                    loc = provider.authCodeUrl(clientId, redirect, scopes, (String) st.get("s"), (String) st.get("n"), Codec.pkceChallenge((String) st.get("v")), authArgs);
                } catch (Exception e) {
                    c.exit(500, "An unexpected error occurred");
                    return;
                }
                Exit e = c.exit(302, null);
                e.headers.set("Location", loc);
                e.headers.set("Cache-Control", "no-store");
                Codec.setCookie(e.headers, stateCookie, sealer().seal(st, 600), cookies(c, 600));
                return;
            }
        }

        if (sess == null) {
            Plugins.unauthorized(c, anonymous, 401, unauthorizedMsg, "Bearer realm=\"" + c.host + "\"");
            return;
        }

        // Authorization.
        Map<String, Object> claims = sess.claims;
        if (!satisfies(scopesRequired, Jwt.claimList(claims, scopesClaim)) || !satisfies(audienceRequired, Jwt.claimList(claims, audienceClaim))
            || !satisfies(groupsRequired, Jwt.claimList(claims, groupsClaim))) {
            c.exit(403, forbiddenMsg);
            return;
        }
        String credential = U.str(Jwt.claimAt(claims, credentialClaim));
        if (!consumerClaim.isEmpty()) {
            Map<String, Object> consumer = null;
            String v = U.str(Jwt.claimAt(claims, consumerClaim));
            if (v != null && !v.isEmpty()) {
                for (String by : consumerBy) {
                    consumer = by.equals("id") ? c.data.entity("consumers", v) : c.data.by("consumers", by, v);
                    if (consumer != null) break;
                }
            }
            if (consumer != null) {
                c.authenticate(consumer, null, credential);
            } else if (!consumerOptional) {
                Plugins.unauthorized(c, anonymous, 403, forbiddenMsg, "");
                return;
            }
        }
        if (c.consumer == null && credential != null && !credential.isEmpty()) {
            c.headers.set("X-Credential-Identifier", credential);
            c.credId = credential;
        }
        if (!authGroupsClaim.isEmpty()) {
            List<String> g = Jwt.claimList(claims, authGroupsClaim);
            c.groups = g == null ? new ArrayList<>() : g;
        }

        // Upstream headers.
        if (hideCredentials && credentialsInHeader) c.headers.del("Authorization");
        setTokenHeader(c, upAccessHeader, sess.access);
        setTokenHeader(c, upIdHeader, sess.id);
        for (int i = 0; i < upClaims.size() && i < upNames.size(); i++) {
            Object v = Jwt.claimAt(claims, List.of(upClaims.get(i).split("\\.")));
            if (v instanceof String s) c.headers.set(upNames.get(i), s);
            else if (v instanceof List<?>) c.headers.set(upNames.get(i), String.join(",", U.strings(v)));
            else if (v != null) c.headers.set(upNames.get(i), Json.write(v));
        }
    }

    static void register() {
        Plugin.register(new Plugin.Def("openid-connect", 1050).noConsumer().fields(
            str("issuer").req().help("Issuer URL; discovery is read from <issuer>/.well-known/openid-configuration"),
            strArr("client_id"), new Field("client_secret", ARRAY).of(new Field(null, STRING).secret()), strArr("redirect_uri"), strArr("scopes", "openid"),
            new Field("auth_methods", ARRAY).of(new Field(null, STRING).oneOf(METHODS)).def(List.of(METHODS)),
            strArr("audience_required"), strArr("audience_claim", "aud"), strArr("scopes_required"), strArr("scopes_claim", "scope"),
            strArr("groups_required"), strArr("groups_claim", "groups"), strArr("consumer_claim"),
            new Field("consumer_by", ARRAY).of(new Field(null, STRING).oneOf("id", "username", "custom_id")).def(List.of("username", "custom_id")),
            bool("consumer_optional", false), strArr("credential_claim", "sub"), strArr("authenticated_groups_claim"), str("anonymous"), num("leeway").def(0),
            str("session_cookie_name").def("session"), str("session_secret").secret(), num("session_absolute_timeout").def(86400),
            str("authorization_cookie_name").def("authorization"), strArr("authorization_query_args_names"), strArr("authorization_query_args_values"),
            str("login_action").def("upstream").oneOf("upstream", "redirect"), strArr("login_redirect_uri"), str("logout_uri_suffix"), strArr("logout_redirect_uri"),
            str("upstream_access_token_header").def("authorization:bearer"), str("upstream_id_token_header"),
            strArr("upstream_headers_claims"), strArr("upstream_headers_names"), str("introspection_endpoint"), bool("hide_credentials", false),
            str("unauthorized_error_message").def("Unauthorized"), str("forbidden_error_message").def("Forbidden")
        ).validate(m -> {
            Cfg c = new Cfg(m);
            try {
                URI u = URI.create(c.str("issuer"));
                if (u.getHost() == null || !(u.getScheme().equals("https") || u.getScheme().equals("http"))) throw new IllegalArgumentException();
            } catch (RuntimeException e) {
                return U.obj("issuer", "missing host in url");
            }
            if (c.strings("upstream_headers_claims").size() != c.strings("upstream_headers_names").size()) {
                return U.obj("upstream_headers_names", "must have as many entries as upstream_headers_claims");
            }
            List<String> ms = c.strings("auth_methods");
            if (c.strings("client_id").isEmpty() && ms.size() != METHODS.length && (ms.contains("authorization_code") || ms.contains("introspection") || ms.contains("password"))) {
                return U.obj("client_id", "required field missing");
            }
            return null;
        }).factory((e, cfg) -> new OidcPlugin(cfg)));
    }
}
