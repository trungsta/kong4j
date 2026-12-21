package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Exit;
import kong4j.plugin.Plugin;
import kong4j.schema.Field;
import kong4j.util.Hdr;
import kong4j.util.U;

public final class TrafficPlugins {
    private TrafficPlugins() {}

    /** An IP network; addresses are compared as numbers so IPv4 and IPv6 both work. */
    public record Net(BigInteger base, int bits, int size) {
        public static Net parse(String s) {
            try {
                int slash = s.indexOf('/');
                String host = slash < 0 ? s : s.substring(0, slash);
                if (!host.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException("not an IP address: " + s);
                byte[] a = InetAddress.getByName(host).getAddress();
                int size = a.length * 8;
                int bits = slash < 0 ? size : Integer.parseInt(s.substring(slash + 1));
                if (bits < 0 || bits > size) throw new IllegalArgumentException("invalid prefix length in " + s);
                return new Net(new BigInteger(1, a).shiftRight(size - bits), bits, size);
            } catch (IllegalArgumentException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalArgumentException("not an IP address: " + s);
            }
        }

        public boolean contains(byte[] addr) {
            return addr.length * 8 == size && new BigInteger(1, addr).shiftRight(size - bits).equals(base);
        }
    }

    static List<Net> nets(List<String> l) {
        List<Net> out = new ArrayList<>();
        for (String s : l) out.add(Net.parse(s));
        return out;
    }

    static boolean in(List<Net> nets, byte[] addr) {
        for (Net n : nets) if (n.contains(addr)) return true;
        return false;
    }

    record IpRestriction(List<Net> allow, List<Net> deny, int status, String message) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            byte[] addr;
            try {
                addr = InetAddress.getByName(c.clientIp).getAddress();
            } catch (Exception e) {
                c.exit(status, message);
                return;
            }
            if (in(deny, addr) || (!allow.isEmpty() && !in(allow, addr))) c.exit(status, message);
        }
    }

    /** Fails the read once more than max bytes have been consumed. */
    static final class Capped extends InputStream {
        private final InputStream in;
        private long left;

        Capped(InputStream in, long max) {
            this.in = in;
            this.left = max;
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            if (b >= 0 && --left < 0) throw new IOException("request body too large");
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = in.read(b, off, len);
            if (n > 0 && (left -= n) < 0) throw new IOException("request body too large");
            return n;
        }
    }

    record SizeLimit(long max, boolean requireLength) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            if (c.contentLength > max) {
                c.exit(413, "Request size limit exceeded");
            } else if (c.contentLength < 0) {
                if (requireLength) c.exit(411, "A valid Content-Length header is required");
                else c.body = new Capped(c.body, max);
            }
        }
    }

    record Termination(int status, String message, String body, String contentType, String trigger, boolean echo) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            if (!trigger.isEmpty() && c.headers.val(trigger).isEmpty() && c.queryParam(trigger) == null) return;
            if (echo) {
                Map<String, Object> req = new LinkedHashMap<>();
                req.put("scheme", c.scheme);
                req.put("host", c.host);
                req.put("method", c.method);
                req.put("uri", c.requestUri());
                req.put("headers", LoggingPlugins.flat(c.headers));
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("message", message);
                out.put("request", req);
                out.put("matched_route", c.route);
                c.exit(status, out);
            } else if (!body.isEmpty()) {
                c.exit(status, body.getBytes(java.nio.charset.StandardCharsets.UTF_8)).contentType = contentType;
            } else {
                c.exit(status, message);
            }
        }
    }

    record BotDetection(List<Pattern> allow, List<Pattern> deny) implements Plugin.Accesser {
        @Override
        public void access(Ctx c) {
            String ua = c.headers.val("User-Agent");
            if (ua.isEmpty()) return;
            for (Pattern p : allow) if (p.matcher(ua).find()) return;
            for (Pattern p : deny) {
                if (p.matcher(ua).find()) {
                    c.exit(403, "Forbidden");
                    return;
                }
            }
        }
    }

    static final class Cors implements Plugin.Accesser, Plugin.HeaderFilter {
        boolean any, credentials, preflightContinue, privateNetwork;
        final Set<String> origins = new HashSet<>();
        final List<Pattern> originPatterns = new ArrayList<>();
        String methods, headers, exposed, maxAge = "";

        private boolean apply(Ctx c, Hdr h) {
            String o = c.headers.val("Origin"), allowed = null;
            boolean vary = true;
            if (any) {
                if (credentials && !o.isEmpty()) {
                    allowed = o;
                } else {
                    allowed = "*";
                    vary = false;
                }
            } else if (o.isEmpty()) {
                vary = false;
            } else if (origins.contains(o)) {
                allowed = o;
            } else {
                for (Pattern p : originPatterns) if (p.matcher(o).matches()) allowed = o;
            }
            if (vary) h.add("Vary", "Origin");
            if (allowed == null) return false;
            h.set("Access-Control-Allow-Origin", allowed);
            if (credentials && !allowed.equals("*")) h.set("Access-Control-Allow-Credentials", "true");
            return true;
        }

        @Override
        public void access(Ctx c) {
            if (!c.method.equals("OPTIONS") || c.headers.val("Origin").isEmpty() || c.headers.val("Access-Control-Request-Method").isEmpty() || preflightContinue) return;
            c.set("cors.done", true);
            Exit e = c.exit(200, null);
            Hdr h = e.headers;
            if (apply(c, h)) {
                h.set("Access-Control-Allow-Methods", methods);
                String requested = c.headers.val("Access-Control-Request-Headers");
                if (!headers.isEmpty()) {
                    h.set("Access-Control-Allow-Headers", headers);
                } else if (!requested.isEmpty()) {
                    h.set("Access-Control-Allow-Headers", requested);
                    h.add("Vary", "Access-Control-Request-Headers");
                }
                if (!maxAge.isEmpty()) h.set("Access-Control-Max-Age", maxAge);
                if (privateNetwork && c.headers.val("Access-Control-Request-Private-Network").equals("true")) h.set("Access-Control-Allow-Private-Network", "true");
            }
        }

        @Override
        public void headerFilter(Ctx c, Hdr h, int status) {
            if (c.get("cors.done") != null) return;
            // The gateway's answer replaces whatever the upstream said about CORS.
            h.del("Access-Control-Allow-Origin");
            h.del("Access-Control-Allow-Credentials");
            h.del("Access-Control-Expose-Headers");
            if (apply(c, h) && !exposed.isEmpty()) h.set("Access-Control-Expose-Headers", exposed);
        }
    }

    static List<Pattern> patterns(List<String> l) {
        List<Pattern> out = new ArrayList<>();
        for (String s : l) out.add(Pattern.compile(s));
        return out;
    }

    static void register() {
        Plugin.register(new Plugin.Def("ip-restriction", 990).fields(strArr("allow"), strArr("deny"), num("status").def(403), str("message").def("Your IP address is not allowed"))
            .validate(m -> {
                Cfg c = new Cfg(m);
                if (c.strings("allow").isEmpty() && c.strings("deny").isEmpty()) {
                    return U.obj("@entity", U.arr("at least one of these fields must be non-empty: 'allow', 'deny'"));
                }
                for (String f : List.of("allow", "deny")) {
                    try {
                        nets(c.strings(f));
                    } catch (IllegalArgumentException e) {
                        return U.obj(f, "invalid ip or cidr range: " + e.getMessage());
                    }
                }
                return null;
            })
            .factory((e, cfg) -> new IpRestriction(nets(cfg.strings("allow")), nets(cfg.strings("deny")), cfg.integer("status"), cfg.str("message"))));

        Plugin.register(new Plugin.Def("request-size-limiting", 951).fields(integer("allowed_payload_size").def(128),
            str("size_unit").def("megabytes").oneOf("megabytes", "kilobytes", "bytes"), bool("require_content_length", false))
            .factory((e, cfg) -> {
                long unit = switch (cfg.str("size_unit")) {
                    case "megabytes" -> 1L << 20;
                    case "kilobytes" -> 1L << 10;
                    default -> 1L;
                };
                return new SizeLimit(cfg.integer("allowed_payload_size") * unit, cfg.bool("require_content_length"));
            }));

        Plugin.register(new Plugin.Def("request-termination", 2).fields(integer("status_code").def(503).between(100, 599), str("message"), str("content_type"),
            str("body"), bool("echo", false), str("trigger"))
            .validate(m -> {
                Cfg c = new Cfg(m);
                return c.has("message") && (c.has("body") || c.has("content_type")) ? U.obj("@entity", U.arr("message cannot be used with content_type or body")) : null;
            })
            .factory((e, cfg) -> {
                int status = cfg.integer("status_code");
                String msg = cfg.str("message");
                if (msg.isEmpty()) msg = status == 503 ? "Service unavailable" : kong4j.proxy.ProxyServer.reason(status);
                String ct = cfg.str("content_type").isEmpty() ? "application/json; charset=utf-8" : cfg.str("content_type");
                return new Termination(status, msg, cfg.str("body"), ct, cfg.str("trigger"), cfg.bool("echo"));
            }));

        Plugin.register(new Plugin.Def("bot-detection", 2500).fields(strArr("allow"), strArr("deny"))
            .validate(m -> {
                for (String f : List.of("allow", "deny")) {
                    try {
                        patterns(new Cfg(m).strings(f));
                    } catch (RuntimeException e) {
                        return U.obj(f, "invalid regex: " + e.getMessage());
                    }
                }
                return null;
            })
            .factory((e, cfg) -> new BotDetection(patterns(cfg.strings("allow")), patterns(cfg.strings("deny")))));

        String[] methods = {"GET", "HEAD", "PUT", "PATCH", "POST", "DELETE", "OPTIONS", "TRACE", "CONNECT"};
        Plugin.register(new Plugin.Def("cors", 2000).fields(strArr("origins"), strArr("headers"), strArr("exposed_headers"),
            new Field("methods", ARRAY).of(new Field(null, STRING).oneOf(methods)).def(List.of(methods)),
            num("max_age"), bool("credentials", false), bool("preflight_continue", false), bool("private_network", false))
            .factory((e, cfg) -> {
                Cors p = new Cors();
                p.methods = String.join(",", cfg.strings("methods"));
                p.headers = String.join(",", cfg.strings("headers"));
                p.exposed = String.join(",", cfg.strings("exposed_headers"));
                p.credentials = cfg.bool("credentials");
                p.preflightContinue = cfg.bool("preflight_continue");
                p.privateNetwork = cfg.bool("private_network");
                if (cfg.has("max_age")) p.maxAge = Integer.toString(cfg.integer("max_age"));
                List<String> origins = cfg.strings("origins");
                p.any = origins.isEmpty();
                for (String o : origins) {
                    if (o.equals("*")) p.any = true;
                    else if (!Pattern.compile("[*+?()\\[\\]{}|\\\\^$]").matcher(o).find()) p.origins.add(o);
                    else p.originPatterns.add(Pattern.compile(o));
                }
                return p;
            }));
    }
}
