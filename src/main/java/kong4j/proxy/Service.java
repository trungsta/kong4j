package kong4j.proxy;

import java.net.http.HttpClient;
import java.util.Map;

/** A compiled gateway service. */
final class Service {
    Map<String, Object> entity;
    String id, scheme, host, hostPort, hostHeader, path;
    int retries, readTimeoutMs;
    boolean enabled;
    HttpClient client;
    Balancer balancer;
}
