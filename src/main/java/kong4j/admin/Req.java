package kong4j.admin;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.sun.net.httpserver.HttpExchange;

import kong4j.dao.ApiError;
import kong4j.plugin.Ctx;
import kong4j.sso.Codec;
import kong4j.util.Hdr;
import kong4j.util.Http;
import kong4j.util.Json;

/** One Admin API request and its response. */
final class Req {
    static final int MAX_BODY = 16 << 20;

    final HttpExchange ex;
    final String method, path;
    final List<String> segs = new ArrayList<>();
    final Map<String, List<String>> query;
    final Hdr headers;
    final Hdr out = new Hdr();
    private byte[] body;
    private Map<String, String> cookies;
    boolean sent;

    Req(HttpExchange ex, String rawPath) {
        this.ex = ex;
        this.method = ex.getRequestMethod();
        this.path = rawPath;
        this.headers = Http.requestHeaders(ex);
        this.query = Ctx.parseQuery(ex.getRequestURI().getRawQuery());
        for (String s : rawPath.split("/")) {
            if (s.isEmpty()) continue;
            try {
                segs.add(URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8));
            } catch (IllegalArgumentException e) {
                segs.add(s);
            }
        }
    }

    boolean get() { return method.equals("GET") || method.equals("HEAD"); }

    String param(String name) {
        List<String> v = query.get(name);
        return v == null || v.isEmpty() ? null : v.get(0);
    }

    String host() { return headers.val("Host"); }

    boolean tls() { return Http.scheme(ex).equals("https"); }

    String cookie(String name) {
        if (cookies == null) cookies = Codec.parseCookies(headers.all("Cookie"));
        return cookies.get(name);
    }

    byte[] bytes() {
        if (body == null) {
            try {
                body = ex.getRequestBody().readNBytes(MAX_BODY + 1);
            } catch (IOException e) {
                throw ApiError.message(400, "Cannot parse request body");
            }
            if (body.length > MAX_BODY) throw ApiError.message(413, "Request body too large");
        }
        return body;
    }

    Body.Parsed body() { return Body.parse(bytes(), headers.get("Content-Type")); }

    void json(int status, Object v) throws IOException {
        sent = true;
        if (status == 204) Http.send(ex, 204, out, null);
        else Http.json(ex, status, out, v);
    }

    void send(int status, String contentType, String text) throws IOException {
        sent = true;
        out.set("Content-Type", contentType);
        Http.send(ex, status, out, text.getBytes(StandardCharsets.UTF_8));
    }

    void redirect(int status, String location) throws IOException {
        sent = true;
        out.set("Location", location);
        Http.send(ex, status, out, null);
    }

    void message(int status, String msg) throws IOException { json(status, Map.of("message", msg)); }

    static String jsonString(Object v) { return Json.write(v); }
}
