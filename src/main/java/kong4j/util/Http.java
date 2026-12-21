package kong4j.util;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.Executors;

import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

/** Thin helpers over the JDK's built-in HTTP server. */
public final class Http {
    private Http() {}

    static {
        // Keep-alive behaviour of the JDK server; only applied when not set by the operator.
        for (String[] kv : new String[][] {{"sun.net.httpserver.nodelay", "true"}, {"sun.net.httpserver.idleInterval", "75"},
            {"sun.net.httpserver.maxIdleConnections", "10000"}, {"sun.net.httpserver.maxReqHeaders", "500"}}) {
            if (System.getProperty(kv[0]) == null) System.setProperty(kv[0], kv[1]);
        }
    }

    /** Starts a server that handles each request on its own virtual thread. tls may be null. */
    public static HttpServer listen(InetSocketAddress addr, HttpHandler handler, SSLContext tls) throws IOException {
        HttpServer server;
        if (tls != null) {
            HttpsServer https = HttpsServer.create(addr, 4096);
            https.setHttpsConfigurator(new HttpsConfigurator(tls) {
                @Override
                public void configure(HttpsParameters params) {
                    javax.net.ssl.SSLParameters p = getSSLContext().getDefaultSSLParameters();
                    p.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
                    params.setSSLParameters(p);
                }
            });
            server = https;
        } else {
            server = HttpServer.create(addr, 4096);
        }
        server.createContext("/", handler);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        return server;
    }

    public static InetSocketAddress parseAddr(String hostPort) {
        int i = hostPort.lastIndexOf(':');
        String host = hostPort.substring(0, i).replace("[", "").replace("]", "");
        return new InetSocketAddress(host, Integer.parseInt(hostPort.substring(i + 1)));
    }

    public static Hdr requestHeaders(HttpExchange ex) { return new Hdr(ex.getRequestHeaders()); }

    /** Sends a complete response. body may be null. Returns the number of body bytes written. */
    public static long send(HttpExchange ex, int status, Hdr headers, byte[] body) throws IOException {
        if (headers != null) {
            headers.entries().forEach((k, v) -> {
                if (!k.equalsIgnoreCase("Content-Length") && !k.equalsIgnoreCase("Transfer-Encoding")) ex.getResponseHeaders().put(k, new ArrayList<>(v));
            });
        }
        boolean head = ex.getRequestMethod().equals("HEAD");
        if (body == null || body.length == 0 || head || status == 204 || status == 304 || status < 200) {
            ex.sendResponseHeaders(status, -1);
            return 0;
        }
        ex.sendResponseHeaders(status, body.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(body);
        }
        return body.length;
    }

    public static long json(HttpExchange ex, int status, Hdr headers, Object value) throws IOException {
        Hdr h = headers == null ? new Hdr() : headers;
        h.set("Content-Type", "application/json; charset=utf-8");
        return send(ex, status, h, Json.write(value).getBytes(StandardCharsets.UTF_8));
    }

    public static String scheme(HttpExchange ex) { return ex instanceof com.sun.net.httpserver.HttpsExchange ? "https" : "http"; }
}
