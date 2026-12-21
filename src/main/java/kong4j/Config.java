package kong4j;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import kong4j.plugins.TrafficPlugins;
import kong4j.util.Json;

/** Settings, loaded the way Kong does: defaults, then an optional kong.conf-style file, then KONG_* environment variables. */
public final class Config {
    /** One entry of a *_listen setting. */
    public record Listener(String addr, boolean ssl) {}

    private static final Map<String, String> DEFAULTS = new TreeMap<>(Map.ofEntries(
        Map.entry("database", "embedded"), Map.entry("prefix", "kong4j-data"),
        Map.entry("proxy_listen", "0.0.0.0:8000, 0.0.0.0:8443 ssl"), Map.entry("admin_listen", "127.0.0.1:8001"),
        Map.entry("admin_gui_listen", "127.0.0.1:8002"), Map.entry("status_listen", "off"),
        Map.entry("pg_host", "127.0.0.1"), Map.entry("pg_port", "5432"), Map.entry("pg_user", "kong"), Map.entry("pg_password", ""),
        Map.entry("pg_database", "kong"), Map.entry("pg_ssl", "off"), Map.entry("db_update_frequency", "5"), Map.entry("declarative_config", ""),
        Map.entry("ssl_cert", ""), Map.entry("ssl_cert_key", ""), Map.entry("trusted_ips", ""), Map.entry("real_ip_header", "X-Real-IP"),
        Map.entry("headers", "server_tokens, latency_tokens"), Map.entry("admin_gui_auth", ""), Map.entry("admin_gui_auth_conf", ""),
        Map.entry("admin_gui_url", ""), Map.entry("admin_gui_session_ttl", "43200"), Map.entry("admin_token", ""), Map.entry("password", ""),
        Map.entry("log_level", "notice")));
    private static final Set<String> SECRET = Set.of("pg_password", "admin_token", "password", "admin_gui_auth_conf");

    private final Map<String, String> values = new TreeMap<>(DEFAULTS);
    public String database;
    public List<Listener> proxy, admin, adminGui, status;
    public List<TrafficPlugins.Net> trustedIps = new ArrayList<>();
    public Map<String, Object> adminGuiConf = new LinkedHashMap<>();
    public double updateSeconds = 5;

    /** Reads the configuration; file may be null. */
    public static Config load(String file, Map<String, String> env) throws IOException {
        Config c = new Config();
        if (file != null && !file.isEmpty()) {
            for (String raw : Files.readAllLines(Path.of(file), StandardCharsets.UTF_8)) {
                String line = raw.trim();
                int eq = line.indexOf('=');
                if (line.isEmpty() || line.startsWith("#") || eq < 0) continue;
                String v = line.substring(eq + 1).trim();
                int hash = v.indexOf(" #");
                if (hash >= 0 && !v.startsWith("{")) v = v.substring(0, hash).trim();
                c.values.put(line.substring(0, eq).trim(), v);
            }
        }
        env.forEach((k, v) -> {
            for (String prefix : List.of("KONG_", "KONG4J_")) if (k.startsWith(prefix)) c.values.put(k.substring(prefix.length()).toLowerCase(), v);
        });
        c.parse();
        return c;
    }

    public String get(String k) { return values.getOrDefault(k, ""); }

    public int integer(String k) {
        try {
            return Integer.parseInt(get(k).trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    public boolean on(String k) { return Set.of("on", "true", "1", "yes").contains(get(k).toLowerCase()); }

    private static List<Listener> listen(String name, String v) {
        List<Listener> out = new ArrayList<>();
        v = v.trim();
        if (v.isEmpty() || v.equals("off")) return out;
        for (String entry : v.split(",")) {
            String[] f = entry.trim().split("\\s+");
            if (f[0].isEmpty()) continue;
            if (!f[0].contains(":")) throw new IllegalArgumentException(name + ": invalid listen address \"" + f[0] + "\"");
            out.add(new Listener(f[0], List.of(f).contains("ssl")));
        }
        return out;
    }

    private void parse() {
        database = get("database").toLowerCase();
        if (!Set.of("embedded", "postgres", "off").contains(database)) throw new IllegalArgumentException("database must be embedded, postgres or off (got \"" + database + "\")");
        proxy = listen("proxy_listen", get("proxy_listen"));
        admin = listen("admin_listen", get("admin_listen"));
        adminGui = listen("admin_gui_listen", get("admin_gui_listen"));
        status = listen("status_listen", get("status_listen"));
        for (String ip : get("trusted_ips").split(",")) {
            if (ip.isBlank()) continue;
            try {
                trustedIps.add(TrafficPlugins.Net.parse(ip.trim()));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("trusted_ips: " + e.getMessage());
            }
        }
        String conf = get("admin_gui_auth_conf");
        if (!conf.isEmpty()) {
            try {
                adminGuiConf = Json.parseObject(conf);
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("admin_gui_auth_conf must be a JSON object: " + e.getMessage());
            }
        }
        try {
            updateSeconds = Math.max(0.1, Double.parseDouble(get("db_update_frequency")));
        } catch (NumberFormatException e) {
            updateSeconds = 5;
        }
    }

    public String jdbcUrl() {
        return "jdbc:postgresql://" + get("pg_host") + ":" + get("pg_port") + "/" + URLEncoder.encode(get("pg_database"), StandardCharsets.UTF_8)
            + "?sslmode=" + (on("pg_ssl") ? "require" : "disable");
    }

    /** The settings with secrets masked, for GET /. */
    public Map<String, Object> publicView() {
        Map<String, Object> out = new LinkedHashMap<>();
        values.forEach((k, v) -> {
            if (DEFAULTS.containsKey(k)) out.put(k, SECRET.contains(k) && !v.isEmpty() ? "******" : v);
        });
        if (database.equals("embedded")) {
            // Clients that only know Kong treat anything but "off" as DB mode.
            out.put("database", "postgres");
            out.put("kong4j_database", "embedded");
        }
        return out;
    }
}
