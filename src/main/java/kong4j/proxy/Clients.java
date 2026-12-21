package kong4j.proxy;

import java.net.Socket;
import java.net.http.HttpClient;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import kong4j.util.Pem;

/** HTTP clients for upstream traffic, shared between services with the same settings. */
final class Clients {
    private Clients() {}

    static {
        // Lets the proxy set the upstream Host header. Must be set before the
        // JDK HTTP client is first used.
        if (System.getProperty("jdk.httpclient.allowRestrictedHeaders") == null) System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        if (System.getProperty("jdk.httpclient.keepalive.timeout") == null) System.setProperty("jdk.httpclient.keepalive.timeout", "60");
    }

    static void init() { /* triggers the static initialiser */ }

    private static final ConcurrentHashMap<String, HttpClient> CACHE = new ConcurrentHashMap<>();

    /** Accepts any server certificate, like Kong does unless tls_verify is on. */
    private static final TrustManager TRUST_ALL = new X509ExtendedTrustManager() {
        @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) { }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) { }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) { }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) { }
        @Override public void checkClientTrusted(X509Certificate[] c, String a) { }
        @Override public void checkServerTrusted(X509Certificate[] c, String a) { }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    };

    static HttpClient build(int connectTimeoutMs, boolean verify, Pem.Pair clientCert) {
        try {
            HttpClient.Builder b = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofMillis(Math.max(1, connectTimeoutMs))).executor(Executors.newVirtualThreadPerTaskExecutor());
            if (!verify || clientCert != null) {
                KeyManager[] kms = null;
                if (clientCert != null) {
                    KeyStore ks = KeyStore.getInstance("PKCS12");
                    ks.load(null, null);
                    ks.setKeyEntry("client", clientCert.key(), new char[0], clientCert.chain());
                    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(ks, new char[0]);
                    kms = kmf.getKeyManagers();
                }
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(kms, verify ? null : new TrustManager[] {TRUST_ALL}, null);
                b.sslContext(ctx);
            }
            return b.build();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static HttpClient shared(int connectTimeoutMs, boolean verify, String clientCertId, Pem.Pair clientCert) {
        return CACHE.computeIfAbsent(connectTimeoutMs + "|" + verify + "|" + clientCertId, k -> build(connectTimeoutMs, verify, clientCert));
    }
}
