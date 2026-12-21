package kong4j.plugin;

import java.io.InputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import kong4j.util.Hdr;
import kong4j.util.U;

/** Carries one proxied request through the plugin phases. Plugins may rewrite the request in place. */
public final class Ctx {
    // The request, as it will be sent upstream.
    public String method;
    public String path;        // decoded request path
    public String rawQuery;    // null when the request has no query string
    public String host;        // Host header as sent by the client
    public Hdr headers;        // request headers
    public InputStream body;
    public long contentLength; // -1 when unknown
    public String sni;         // TLS server name, if any

    public Lookup data;
    public Map<String, Object> route, service, consumer, cred;
    public String credId;
    public List<String> groups;
    public boolean anonymous;
    public String clientIp, requestId, scheme;
    public long startNanos, startMillis;

    /** The part of the request path consumed by the route. */
    public String matchedPath = "";
    /** May be rewritten by plugins before proxying. */
    public String upstreamPath;

    public Exit exit;
    /** Headers a plugin wants on the response whatever happens next (for example Set-Cookie). */
    public final Hdr responseHeaders = new Hdr();

    // Filled in as the request progresses; used by logging plugins.
    public int status, upstreamStatus, tries;
    public long bytesSent, upstreamLatencyMs, proxyLatencyMs;
    public String upstreamAddr;

    private Map<String, Object> shared;
    private Map<String, List<String>> query;
    private Map<String, String> cookies;

    public void set(String k, Object v) {
        if (shared == null) shared = new HashMap<>();
        shared.put(k, v);
    }

    public Object get(String k) { return shared == null ? null : shared.get(k); }

    /** Short-circuits the request with a gateway-generated response. */
    public Exit exit(int status, Object body) {
        exit = new Exit(status, body);
        return exit;
    }

    public static Map<String, List<String>> parseQuery(String raw) {
        Map<String, List<String>> q = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) return q;
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) continue;
            int i = pair.indexOf('=');
            String k = i < 0 ? pair : pair.substring(0, i), v = i < 0 ? "" : pair.substring(i + 1);
            try {
                q.computeIfAbsent(URLDecoder.decode(k, StandardCharsets.UTF_8), x -> new ArrayList<>()).add(URLDecoder.decode(v, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException bad) {
                q.computeIfAbsent(k, x -> new ArrayList<>()).add(v);
            }
        }
        return q;
    }

    public static String encodeQuery(Map<String, List<String>> q) {
        StringBuilder sb = new StringBuilder();
        q.forEach((k, vs) -> {
            for (String v : vs) {
                if (sb.length() > 0) sb.append('&');
                sb.append(URLEncoder.encode(k, StandardCharsets.UTF_8)).append('=').append(URLEncoder.encode(v, StandardCharsets.UTF_8));
            }
        });
        return sb.toString();
    }

    /** The parsed query string; call {@link #saveQuery()} after changing it. */
    public Map<String, List<String>> query() {
        if (query == null) query = parseQuery(rawQuery);
        return query;
    }

    public String queryParam(String name) {
        if (rawQuery == null || rawQuery.isEmpty()) return null;
        List<String> v = query().get(name);
        return v == null || v.isEmpty() ? null : v.get(0);
    }

    public void saveQuery() {
        String enc = encodeQuery(query());
        rawQuery = enc.isEmpty() ? null : enc;
    }

    public String requestUri() { return rawQuery == null ? path : path + "?" + rawQuery; }

    public String cookie(String name) {
        if (cookies == null) cookies = Hdr.cookies(headers.all("Cookie"));
        return cookies.get(name);
    }

    public String bearerToken() {
        String a = headers.val("Authorization");
        return a.length() > 7 && a.regionMatches(true, 0, "bearer ", 0, 7) ? a.substring(7).trim() : null;
    }

    private void setOrDel(String k, String v) {
        if (v == null || v.isEmpty()) headers.del(k);
        else headers.set(k, v);
    }

    /** Records the authenticated consumer and sets the headers Kong's auth plugins send upstream. */
    public void authenticate(Map<String, Object> consumer, Map<String, Object> credential, String credIdentifier) {
        this.consumer = consumer;
        this.cred = credential;
        this.credId = credIdentifier;
        this.anonymous = false;
        headers.del("X-Anonymous-Consumer");
        setOrDel("X-Consumer-Id", U.str(consumer.get("id")));
        setOrDel("X-Consumer-Custom-Id", U.str(consumer.get("custom_id")));
        setOrDel("X-Consumer-Username", U.str(consumer.get("username")));
        setOrDel("X-Credential-Identifier", credIdentifier);
    }

    /** Falls back to the configured anonymous consumer; false if it does not exist. */
    public boolean useAnonymous(String idOrUsername) {
        Map<String, Object> c = data.entity("consumers", idOrUsername);
        if (c == null) c = data.by("consumers", "username", idOrUsername);
        if (c == null) return false;
        authenticate(c, null, null);
        anonymous = true;
        headers.set("X-Anonymous-Consumer", "true");
        return true;
    }

    /** Whether an earlier auth plugin already identified a (non-anonymous) consumer. */
    public boolean authenticated() { return consumer != null && !anonymous; }
}
