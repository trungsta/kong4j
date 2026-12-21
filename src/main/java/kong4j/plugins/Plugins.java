package kong4j.plugins;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import kong4j.plugin.Ctx;
import kong4j.plugin.Exit;

/** The bundled plugins. Config field names, defaults, priorities and error responses follow their Kong namesakes. */
public final class Plugins {
    private Plugins() {}

    /** The cluster-wide secret used to seal session cookies when a plugin has no session_secret. Set by the server. */
    public static volatile Supplier<String> nodeSecret = () -> "";

    private static boolean registered;

    public static synchronized void registerAll() {
        if (registered) return;
        registered = true;
        AuthPlugins.register();
        RateLimiting.register();
        TrafficPlugins.register();
        TransformPlugins.register();
        LoggingPlugins.register();
        OidcPlugin.register();
        SamlPlugin.register();
    }

    /** A failed authentication: fall back to the anonymous consumer when configured, otherwise answer with status and message. */
    static void unauthorized(Ctx c, String anonymous, int status, Object msg, String challenge) {
        if (anonymous != null && !anonymous.isEmpty()) {
            if (!c.useAnonymous(anonymous)) c.exit(500, "An unexpected error occurred");
            return;
        }
        Exit e = c.exit(status, msg);
        if (challenge != null && !challenge.isEmpty()) e.header("WWW-Authenticate", challenge);
    }

    static Set<String> set(List<String> l) { return l.isEmpty() ? null : new HashSet<>(l); }

    static String realm(String scheme, String realm) { return realm.isEmpty() ? scheme : scheme + " realm=\"" + realm + "\""; }
}
