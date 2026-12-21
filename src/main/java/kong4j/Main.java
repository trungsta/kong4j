package kong4j;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import kong4j.admin.AdminServer;
import kong4j.admin.Auth;
import kong4j.admin.Body;
import kong4j.admin.Declarative;
import kong4j.dao.ApiError;
import kong4j.dao.Dao;
import kong4j.plugin.Plugin;
import kong4j.plugins.Plugins;
import kong4j.proxy.ProxyServer;
import kong4j.store.Backend;
import kong4j.store.Db;
import kong4j.store.FileBackend;
import kong4j.store.PgBackend;
import kong4j.util.Http;
import kong4j.util.Pem;
import kong4j.util.U;

/** kong4j: an API gateway that speaks Kong's Admin API. */
public final class Main {
    private Main() {}

    public static final String VERSION = "0.1.0";
    /** The Kong release whose Admin API is implemented. */
    public static final String KONG_VERSION = "3.9.1";

    private static final Logger LOG = Logger.getLogger("kong4j");
    private static final String USAGE = "kong4j " + VERSION + " - an API gateway compatible with the Kong " + KONG_VERSION + " Admin API\n\n"
        + "Usage:\n"
        + "  kong4j [start] [-c kong.conf]            run the gateway (the default command)\n"
        + "  kong4j config db_import <file> [-c ...]  load a declarative file into the datastore\n"
        + "  kong4j config db_export [file] [-c ...]  write the datastore as a declarative file\n"
        + "  kong4j config parse <file>               validate a declarative file\n"
        + "  kong4j version\n\n"
        + "Settings come from the optional kong.conf-style file and from KONG_* environment\n"
        + "variables (for example KONG_DATABASE=postgres KONG_PG_HOST=db).";

    public static void main(String[] args) {
        System.setProperty("java.util.logging.SimpleFormatter.format", "%1$tFT%1$tT %4$s %3$s: %5$s%6$s%n");
        // No command (for example "Run" on this class in an IDE) runs the gateway with the default settings.
        if (args.length == 0) args = new String[] {"start"};
        try {
            List<String> rest = new ArrayList<>(List.of(args).subList(1, args.length));
            String conf = null;
            for (int i = 0; i < rest.size() - 1; i++) {
                if (rest.get(i).equals("-c") || rest.get(i).equals("--conf")) {
                    conf = rest.get(i + 1);
                    rest.remove(i + 1);
                    rest.remove(i);
                    break;
                }
            }
            switch (args[0]) {
                case "start" -> start(Config.load(conf, System.getenv()));
                case "config" -> config(Config.load(conf, System.getenv()), rest);
                case "version", "--version", "-v" -> System.out.println("kong4j " + VERSION + " (Kong Admin API " + KONG_VERSION + ")");
                case "help", "--help", "-h" -> System.out.println(USAGE);
                case "migrations" ->System.out.println("kong4j migrates its datastore automatically on start; nothing to do");
                default -> {
                    System.out.println(USAGE);
                    System.exit(2);
                }
            }
        } catch (Exception e) {
            System.err.println("kong4j: " + (e.getMessage() == null ? e.toString() : e.getMessage()));
            System.exit(1);
        }
    }

    private static Dao.PluginInfo pluginInfo(String name) {
        Plugin.Def d = Plugin.get(name);
        return d == null ? null : new Dao.PluginInfo(d.fields, d.validate, d.noConsumer);
    }

    private static Backend open(Config cfg) throws Exception {
        try {
            return switch (cfg.database) {
                case "postgres" -> new PgBackend(cfg.jdbcUrl(), cfg.get("pg_user"), cfg.get("pg_password"));
                case "off" -> FileBackend.memory();
                default -> new FileBackend(Path.of(cfg.get("prefix"), "kong4j.db"));
            };
        } catch (Exception e) {
            throw new Exception("opening the " + cfg.database + " datastore: " + e.getMessage(), e);
        }
    }

    private static void loadFile(Dao dao, String path, boolean wipe) throws Exception {
        Map<String, Object> doc;
        try {
            doc = Body.parseConfig(Files.readString(Path.of(path), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new Exception(path + ": " + e.getMessage());
        }
        try {
            dao.tx(t -> {
                if (wipe) Declarative.wipe(t);
                Declarative.load(t, doc);
            });
        } catch (ApiError e) {
            throw new Exception(path + ": " + e.getMessage());
        }
    }

    private static void config(Config cfg, List<String> args) throws Exception {
        if (args.isEmpty()) throw new Exception("usage: kong4j config db_import|db_export|parse <file>");
        Plugins.registerAll();
        String cmd = args.get(0);
        try (Backend backend = cmd.equals("parse") ? FileBackend.memory() : open(cfg)) {
            Dao dao = new Dao(new Db(backend));
            dao.plugins = Main::pluginInfo;
            switch (cmd) {
                case "parse", "db_import" -> {
                    if (args.size() != 2) throw new Exception("usage: kong4j config " + cmd + " <file>");
                    loadFile(dao, args.get(1), false);
                    System.out.println(cmd.equals("parse") ? "parse successful" : "import successful");
                }
                case "db_export" -> {
                    String yaml = Body.toYaml(Declarative.export(dao.db));
                    if (args.size() > 1) Files.writeString(Path.of(args.get(1)), yaml);
                    else System.out.print(yaml);
                }
                default -> throw new Exception("unknown config command " + cmd);
            }
        }
    }

    /** A throwaway certificate for when no SNI matches and no ssl_cert is configured. */
    static Pem.Pair selfSigned() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        Instant now = Instant.now();
        X509Certificate cert = Pem.selfSigned(kp, "localhost", now.minus(1, ChronoUnit.HOURS), now.plus(3650, ChronoUnit.DAYS), "localhost");
        return new Pem.Pair(kp.getPrivate(), new X509Certificate[] {cert});
    }

    /** The cluster-wide secret used to seal session cookies, created on first use so that every node shares the same one. */
    static String nodeSecret(Db db) throws Exception {
        Map<String, Object> e = db.get("_internal", "session_secret");
        if (e != null && e.get("value") instanceof String s) return s;
        String[] out = new String[1];
        db.update(tx -> {
            Map<String, Object> cur = tx.get("_internal", "session_secret");
            if (cur != null && cur.get("value") instanceof String s) {
                out[0] = s;
            } else {
                out[0] = U.randomString(48);
                tx.put("_internal", "session_secret", U.obj("id", "session_secret", "value", out[0]));
            }
        });
        return out[0];
    }

    private static void start(Config cfg) throws Exception {
        Level level = switch (cfg.get("log_level").toLowerCase()) {
            case "debug" -> Level.FINE;
            case "warn", "warning" -> Level.WARNING;
            case "error", "crit", "alert", "emerg" -> Level.SEVERE;
            default -> Level.INFO;
        };
        Logger.getLogger("kong4j").setLevel(level);
        Plugins.registerAll();
        Backend backend = open(cfg);
        Db db;
        try {
            db = new Db(backend);
        } catch (Exception e) {
            throw new Exception("loading the configuration: " + e.getMessage(), e);
        }
        Dao dao = new Dao(db);
        dao.plugins = Main::pluginInfo;

        String declarative = cfg.get("declarative_config");
        if (!declarative.isEmpty()) {
            if (!cfg.database.equals("off")) throw new Exception("declarative_config requires database = off (use 'kong4j config db_import' otherwise)");
            loadFile(dao, declarative, true);
        }
        String secret = nodeSecret(db);
        Plugins.nodeSecret = () -> secret;

        ProxyServer.Options po = new ProxyServer.Options();
        po.serverToken = "kong4j/" + VERSION;
        po.trustedIps = cfg.trustedIps;
        po.realIpHeader = cfg.get("real_ip_header");
        po.latencyHeaders = cfg.get("headers").contains("latency_tokens");
        po.defaultCert = cfg.get("ssl_cert").isEmpty() ? selfSigned()
            : Pem.keyPair(Files.readString(Path.of(cfg.get("ssl_cert"))), Files.readString(Path.of(cfg.get("ssl_cert_key"))));
        ProxyServer proxy = new ProxyServer(db, po);

        Auth.Config ac = new Auth.Config();
        ac.mode = cfg.get("admin_gui_auth");
        ac.conf = cfg.adminGuiConf;
        ac.adminToken = cfg.get("admin_token");
        ac.password = cfg.get("password");
        ac.guiUrl = cfg.get("admin_gui_url");
        ac.secret = () -> secret;
        if (cfg.integer("admin_gui_session_ttl") > 0) ac.sessionTtlSeconds = cfg.integer("admin_gui_session_ttl");
        Auth auth = new Auth(ac, db);

        AdminServer.Info info = new AdminServer.Info();
        info.version = VERSION;
        info.kongVersion = KONG_VERSION;
        try {
            info.hostname = InetAddress.getLocalHost().getHostName();
        } catch (java.net.UnknownHostException e) {
            String env = System.getenv("HOSTNAME") != null ? System.getenv("HOSTNAME") : System.getenv("COMPUTERNAME");
            info.hostname = env != null ? env : "localhost";
        }
        info.configuration = cfg.publicView();
        if (backend instanceof PgBackend pg) {
            info.ping = () -> {
                try {
                    pg.ping();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            };
            // Follow changes made through other nodes.
            pg.listen((long) (cfg.updateSeconds * 1000), () -> {
                try {
                    db.sync();
                } catch (Exception e) {
                    LOG.warning("datastore sync failed: " + e.getMessage());
                }
            });
        }
        AdminServer api = new AdminServer(dao, proxy, info, auth);

        SSLContext tls = proxy.sslContext();
        List<HttpServer> servers = new ArrayList<>();
        record Group(String name, List<Config.Listener> listeners, HttpHandler handler) {}
        for (Group g : List.of(new Group("proxy", cfg.proxy, proxy), new Group("admin api", cfg.admin, api),
            new Group("admin gui", cfg.adminGui, api.guiHandler()), new Group("status api", cfg.status, api.statusHandler()))) {
            for (Config.Listener l : g.listeners()) {
                InetSocketAddress addr = Http.parseAddr(l.addr());
                try {
                    servers.add(Http.listen(addr, g.handler(), l.ssl() ? tls : null));
                } catch (Exception e) {
                    throw new Exception(g.name() + " cannot listen on " + l.addr() + ": " + e.getMessage(), e);
                }
                LOG.info("listening: " + g.name() + " on " + l.addr() + (l.ssl() ? " (tls)" : ""));
                if (!auth.enabled() && g.name().startsWith("admin") && !addr.getAddress().isLoopbackAddress()) {
                    LOG.warning("the Admin API is reachable on " + l.addr() + " without authentication; set KONG_ADMIN_GUI_AUTH or KONG_ADMIN_TOKEN, or bind it to 127.0.0.1");
                }
            }
        }
        LOG.info("kong4j " + VERSION + " started; database " + cfg.database + ", " + Plugin.names().size() + " plugins");

        CountDownLatch done = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("shutting down");
            for (HttpServer s : servers) s.stop(5);
            backend.close();
            done.countDown();
        }));
        done.await();
    }
}
