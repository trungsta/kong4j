package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Exit;
import kong4j.plugin.Plugin;
import kong4j.schema.Field;
import kong4j.util.Hdr;
import kong4j.util.U;

final class RateLimiting implements Plugin.Accesser, Plugin.HeaderFilter {
    private record Period(String name, long secs, String header) {}

    private static final List<Period> PERIODS = List.of(new Period("second", 1, "Second"), new Period("minute", 60, "Minute"), new Period("hour", 3600, "Hour"),
        new Period("day", 86400, "Day"), new Period("month", 2592000, "Month"), new Period("year", 31536000, "Year"));

    private record Limit(Period p, long limit) {}

    private static final class Counter {
        long n;
        final long expires;
        Counter(long expires) { this.expires = expires; }
    }

    private record Info(List<Limit> limits, long[] remaining, int worst, long reset) {}

    /** Local counters survive configuration reloads. */
    private static final ConcurrentHashMap<String, Counter> COUNTERS = new ConcurrentHashMap<>();

    static {
        Thread.ofPlatform().daemon().name("kong4j-ratelimit-gc").start(() -> {
            while (true) {
                try {
                    Thread.sleep(30_000);
                } catch (InterruptedException e) {
                    return;
                }
                long now = System.currentTimeMillis() / 1000;
                COUNTERS.values().removeIf(c -> c.expires <= now);
            }
        });
    }

    private final String id, limitBy, header, path, message;
    private final List<Limit> limits = new ArrayList<>();
    private final boolean hide, faultTolerant;
    private final int code;
    private Redis redis;

    private RateLimiting(String id, Cfg cfg) {
        this.id = id;
        limitBy = cfg.str("limit_by");
        header = cfg.str("header_name");
        path = cfg.str("path");
        message = cfg.str("error_message");
        hide = cfg.bool("hide_client_headers");
        faultTolerant = cfg.bool("fault_tolerant");
        code = cfg.integer("error_code");
        for (Period p : PERIODS) if (cfg.has(p.name)) limits.add(new Limit(p, (long) cfg.dbl(p.name)));
        if (cfg.str("policy").equals("redis")) {
            Cfg r = cfg.rec("redis");
            redis = new Redis(r.str("host"), r.integer("port"), r.str("username"), r.str("password"), r.integer("database"), r.integer("timeout"), r.bool("ssl"));
        }
    }

    private String identifier(Ctx c) {
        switch (limitBy) {
            case "consumer":
                if (c.consumer != null) return U.id(c.consumer);
                if (c.cred != null) return U.id(c.cred);
                break;
            case "credential":
                if (c.cred != null) return U.id(c.cred);
                break;
            case "service":
                if (c.service != null) return U.id(c.service);
                break;
            case "header":
                if (!c.headers.val(header).isEmpty()) return c.headers.val(header);
                break;
            case "path":
                if (c.path.equals(path)) return path;
                break;
            default:
        }
        return c.clientIp;
    }

    @Override
    public void access(Ctx c) {
        String ident = identifier(c);
        long now = System.currentTimeMillis() / 1000;
        int n = limits.size();
        long[] remaining = new long[n];
        String[] keys = new String[n];
        for (int i = 0; i < n; i++) {
            Period p = limits.get(i).p;
            keys[i] = id + ":" + ident + ":" + p.name + ":" + (now - now % p.secs);
        }
        boolean over = false;
        if (redis != null) {
            try {
                List<List<String>> cmds = new ArrayList<>();
                for (String k : keys) cmds.add(List.of("GET", "ratelimit:" + k));
                List<Object> replies = redis.run(cmds);
                for (int i = 0; i < n; i++) {
                    long used = replies.get(i) instanceof String s ? Long.parseLong(s) : 0;
                    remaining[i] = limits.get(i).limit - used;
                    over |= used >= limits.get(i).limit;
                }
                if (!over) {
                    cmds.clear();
                    for (int i = 0; i < n; i++) {
                        cmds.add(List.of("INCR", "ratelimit:" + keys[i]));
                        cmds.add(List.of("EXPIRE", "ratelimit:" + keys[i], Long.toString(limits.get(i).p.secs)));
                    }
                    redis.run(cmds);
                }
            } catch (Exception e) {
                if (!faultTolerant) c.exit(500, "An unexpected error occurred");
                return;
            }
        } else {
            // Reserve a unit in every window; undo the reservations if any
            // window turns out to be full, so rejected requests are not counted.
            Counter[] slots = new Counter[n];
            int taken = 0;
            for (int i = 0; i < n; i++) {
                Limit l = limits.get(i);
                long expires = now - now % l.p.secs + l.p.secs;
                Counter ct = COUNTERS.computeIfAbsent(keys[i], k -> new Counter(expires));
                slots[i] = ct;
                synchronized (ct) {
                    remaining[i] = l.limit - ct.n;
                    if (ct.n >= l.limit) {
                        over = true;
                    } else if (!over) {
                        ct.n++;
                        taken = i + 1;
                    }
                }
            }
            if (over) {
                for (int i = 0; i < taken; i++) {
                    synchronized (slots[i]) {
                        slots[i].n--;
                    }
                }
            }
        }
        int worst = 0;
        long reset = 0;
        for (int i = 0; i < n; i++) {
            if (!over) remaining[i]--;
            if (remaining[i] < 0) remaining[i] = 0;
            if (i == 0 || remaining[i] < remaining[worst]) {
                worst = i;
                reset = limits.get(i).p.secs - now % limits.get(i).p.secs;
            }
        }
        c.set("ratelimit:" + id, new Info(limits, remaining, worst, reset));
        if (over) {
            Exit e = c.exit(code, message);
            if (!hide) e.header("Retry-After", Long.toString(reset));
        }
    }

    @Override
    public void headerFilter(Ctx c, Hdr h, int status) {
        if (hide || !(c.get("ratelimit:" + id) instanceof Info info)) return;
        for (int i = 0; i < info.limits.size(); i++) {
            Limit l = info.limits.get(i);
            h.set("X-RateLimit-Limit-" + l.p.header, Long.toString(l.limit));
            h.set("X-RateLimit-Remaining-" + l.p.header, Long.toString(info.remaining[i]));
        }
        h.set("RateLimit-Limit", Long.toString(info.limits.get(info.worst).limit));
        h.set("RateLimit-Remaining", Long.toString(info.remaining[info.worst]));
        h.set("RateLimit-Reset", Long.toString(info.reset));
    }

    static void register() {
        Plugin.Def def = new Plugin.Def("rate-limiting", 910);
        for (Period p : PERIODS) def.fields(num(p.name).check(v -> (double) v <= 0 ? "value must be greater than 0" : null));
        def.fields(
            str("limit_by").def("consumer").oneOf("consumer", "credential", "ip", "service", "header", "path"), str("header_name"), str("path"),
            str("policy").def("local").oneOf("local", "cluster", "redis"), bool("fault_tolerant", true), bool("hide_client_headers", false),
            num("error_code").def(429), str("error_message").def("API rate limit exceeded"), num("sync_rate").def(-1),
            Field.record("redis", str("host"), integer("port").def(6379).between(0, 65535), str("username"), str("password").secret(),
                integer("database").def(0), integer("timeout").def(2000), bool("ssl", false), bool("ssl_verify", false), str("server_name")).req());
        def.validate(m -> {
            Cfg c = new Cfg(m);
            boolean some = false;
            for (Period p : PERIODS) some |= c.has(p.name);
            if (!some) {
                return U.obj("@entity", U.arr("at least one of these fields must be non-empty: 'config.second', 'config.minute', 'config.hour', 'config.day', 'config.month', 'config.year'"));
            }
            if (c.str("policy").equals("cluster")) return U.obj("policy", "the 'cluster' policy (counters in the datastore) is not supported; use 'local' or 'redis'");
            if (c.str("policy").equals("redis") && c.rec("redis").str("host").isEmpty()) return U.obj("redis", U.obj("host", "required field missing"));
            if (c.str("limit_by").equals("header") && !c.has("header_name")) return U.obj("header_name", "required field missing");
            if (c.str("limit_by").equals("path") && !c.has("path")) return U.obj("path", "required field missing");
            return null;
        });
        def.factory((e, cfg) -> new RateLimiting(U.id(e), cfg));
        Plugin.register(def);
    }
}
