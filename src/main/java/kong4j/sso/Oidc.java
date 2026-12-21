package kong4j.sso;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import kong4j.sso.Jwt.Invalid;
import kong4j.util.Json;
import kong4j.util.U;

/** An OpenID Connect identity provider, discovered lazily. Discovery documents and signing keys are cached process-wide. */
public final class Oidc {
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).version(HttpClient.Version.HTTP_1_1).build();
    private static final Map<String, Oidc> PROVIDERS = new ConcurrentHashMap<>();

    public static Oidc provider(String issuer) { return PROVIDERS.computeIfAbsent(issuer, Oidc::new); }

    public final String issuer;
    private Map<String, Object> disc;
    private long discAt, keysAt, refreshAt;
    private Exception discErr;
    private Map<String, PublicKey> keys;
    private List<PublicKey> allKeys = List.of();

    private Oidc(String issuer) { this.issuer = issuer; }

    /** Token validation options. */
    public record Verify(List<String> audience, double leeway, String nonce) {
        public static Verify plain(double leeway) { return new Verify(List.of(), leeway, null); }
    }

    public record Tokens(String access, String id, String refresh, double expiresIn) {}

    private static Map<String, Object> getJson(String url, String bearer) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).header("Accept", "application/json");
        if (bearer != null) b.header("Authorization", "Bearer " + bearer);
        HttpResponse<String> r = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (r.statusCode() != 200) throw new Exception(url + " returned HTTP " + r.statusCode());
        return Json.parseObject(r.body());
    }

    private synchronized Map<String, Object> discover() throws Exception {
        long now = System.currentTimeMillis();
        if (disc != null && now - discAt < 3_600_000) return disc;
        if (discErr != null && now - discAt < 5_000) throw discErr;
        String url = issuer.contains("/.well-known/") ? issuer : issuer.replaceAll("/+$", "") + "/.well-known/openid-configuration";
        discAt = now;
        try {
            disc = getJson(url, null);
            discErr = null;
        } catch (Exception e) {
            if (disc != null) return disc; // keep serving with the last good document
            discErr = new Exception("OIDC discovery failed: " + e.getMessage());
            throw discErr;
        }
        return disc;
    }

    private String endpoint(String name) throws Exception { return U.str(discover().get(name)); }

    private void loadKeys(boolean force) throws Exception {
        long now = System.currentTimeMillis();
        synchronized (this) {
            boolean fresh = keys != null && now - keysAt < 3_600_000;
            if ((fresh && !force) || (force && now - refreshAt < 10_000)) return;
            refreshAt = now;
        }
        Map<String, Object> set = getJson(endpoint("jwks_uri"), null);
        Map<String, PublicKey> byKid = new HashMap<>();
        List<PublicKey> all = new ArrayList<>();
        List<Object> list = U.list(set.get("keys"));
        if (list != null) {
            for (Object o : list) {
                Map<String, Object> k = U.map(o);
                if (k == null) continue;
                String use = U.str(k.get("use"));
                if (use != null && !use.equals("sig")) continue;
                try {
                    PublicKey pk = Jwt.jwk(k);
                    byKid.put(U.strOr(k.get("kid"), ""), pk);
                    all.add(pk);
                } catch (Exception skip) {
                    // a key type we do not support
                }
            }
        }
        synchronized (this) {
            keys = byKid;
            allKeys = all;
            keysAt = System.currentTimeMillis();
        }
    }

    private void checkSignature(Jwt tok) throws Invalid {
        Map<String, PublicKey> byKid;
        List<PublicKey> all;
        synchronized (this) {
            byKid = keys;
            all = allKeys;
        }
        if (!tok.kid().isEmpty()) {
            PublicKey pk = byKid == null ? null : byKid.get(tok.kid());
            if (pk == null) throw new Invalid("unknown signing key");
            tok.verify(pk);
            return;
        }
        for (PublicKey pk : all) {
            try {
                tok.verify(pk);
                return;
            } catch (Invalid next) {
                // try the next key
            }
        }
        throw new Invalid("invalid signature");
    }

    /**
     * Validates a JWT issued by the provider: signature against the provider's
     * JWKS, issuer, expiry and (optionally) audience and nonce.
     */
    public Map<String, Object> verify(String raw, Verify o) throws Exception {
        Jwt tok = Jwt.parse(raw);
        String alg = tok.alg();
        if (alg.isEmpty() || alg.equals("none") || alg.startsWith("HS")) throw new Invalid("algorithm \"" + alg + "\" is not accepted for provider-signed tokens");
        Map<String, Object> d = discover();
        loadKeys(false);
        try {
            checkSignature(tok);
        } catch (Invalid first) {
            loadKeys(true); // the IdP may have rotated its keys
            checkSignature(tok);
        }
        if (!String.valueOf(d.get("issuer")).equals(tok.claims.get("iss"))) throw new Invalid("unexpected issuer \"" + tok.claims.get("iss") + "\"");
        Jwt.validateTimes(tok.claims, o.leeway(), true);
        if (o.audience() != null && !o.audience().isEmpty()) {
            boolean ok = false;
            for (String have : Jwt.audiences(tok.claims)) ok |= o.audience().contains(have);
            if (!ok) throw new Invalid("token audience does not match");
        }
        if (o.nonce() != null && !o.nonce().equals(tok.claims.get("nonce"))) throw new Invalid("nonce mismatch");
        return tok.claims;
    }

    private static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

    public static String form(Map<String, String> f) {
        StringBuilder sb = new StringBuilder();
        f.forEach((k, v) -> sb.append(sb.length() > 0 ? "&" : "").append(enc(k)).append('=').append(enc(v)));
        return sb.toString();
    }

    /** Builds the authorization request URL (code flow with PKCE). */
    public String authCodeUrl(String clientId, String redirectUri, List<String> scopes, String state, String nonce, String challenge, Map<String, String> extra) throws Exception {
        String auth = endpoint("authorization_endpoint");
        Map<String, String> q = new LinkedHashMap<>();
        q.put("response_type", "code");
        q.put("client_id", clientId);
        q.put("redirect_uri", redirectUri);
        q.put("scope", String.join(" ", scopes));
        q.put("state", state);
        if (nonce != null) q.put("nonce", nonce);
        if (challenge != null) {
            q.put("code_challenge", challenge);
            q.put("code_challenge_method", "S256");
        }
        if (extra != null) q.putAll(extra);
        return auth + (auth.contains("?") ? "&" : "?") + form(q);
    }

    private static HttpResponse<String> post(String endpoint, String clientId, String clientSecret, Map<String, String> form) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(endpoint)).timeout(Duration.ofSeconds(10))
            .header("Content-Type", "application/x-www-form-urlencoded").header("Accept", "application/json");
        if (clientSecret != null && !clientSecret.isEmpty()) {
            b.header("Authorization", "Basic " + Base64.getEncoder().encodeToString((enc(clientId) + ":" + enc(clientSecret)).getBytes(StandardCharsets.UTF_8)));
        }
        return HTTP.send(b.POST(HttpRequest.BodyPublishers.ofString(form(form))).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Calls the token endpoint with the given grant parameters. */
    public Tokens token(String clientId, String clientSecret, Map<String, String> form) throws Exception {
        Map<String, String> f = new LinkedHashMap<>(form);
        if (clientSecret == null || clientSecret.isEmpty()) f.put("client_id", clientId);
        HttpResponse<String> r = post(endpoint("token_endpoint"), clientId, clientSecret, f);
        Map<String, Object> t;
        try {
            t = Json.parseObject(r.body());
        } catch (RuntimeException e) {
            throw new Exception("token endpoint returned HTTP " + r.statusCode() + " with a non-JSON body");
        }
        if (r.statusCode() != 200 || t.get("error") != null) {
            throw new Exception("token endpoint refused the request: " + t.get("error") + " " + U.strOr(t.get("error_description"), ""));
        }
        return new Tokens(U.str(t.get("access_token")), U.str(t.get("id_token")), U.str(t.get("refresh_token")), U.dblOr(t.get("expires_in"), 0));
    }

    /** Redeems an authorization code. */
    public Tokens exchange(String clientId, String clientSecret, String code, String redirectUri, String verifier) throws Exception {
        Map<String, String> f = new LinkedHashMap<>();
        f.put("grant_type", "authorization_code");
        f.put("code", code);
        f.put("redirect_uri", redirectUri);
        if (verifier != null) f.put("code_verifier", verifier);
        return token(clientId, clientSecret, f);
    }

    /** Asks the provider whether an opaque token is active (RFC 7662). */
    public Map<String, Object> introspect(String endpoint, String clientId, String clientSecret, String token) throws Exception {
        if (endpoint == null || endpoint.isEmpty()) endpoint = endpoint("introspection_endpoint");
        if (endpoint == null) throw new Exception("the provider has no introspection endpoint");
        HttpResponse<String> r = post(endpoint, clientId, clientSecret, Map.of("token", token));
        if (r.statusCode() != 200) throw new Exception("introspection endpoint returned HTTP " + r.statusCode());
        Map<String, Object> out = Json.parseObject(r.body());
        if (!U.bool(out.get("active"))) throw new Invalid("token is not active");
        return out;
    }

    /** The provider's RP-initiated logout URL, if any. */
    public String endSessionUrl() {
        try {
            return endpoint("end_session_endpoint");
        } catch (Exception e) {
            return null;
        }
    }
}
