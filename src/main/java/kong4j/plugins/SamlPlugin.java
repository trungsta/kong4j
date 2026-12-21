package kong4j.plugins;

import static kong4j.schema.Field.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import kong4j.plugin.Cfg;
import kong4j.plugin.Ctx;
import kong4j.plugin.Exit;
import kong4j.plugin.Plugin;
import kong4j.sso.Codec;
import kong4j.sso.Saml;
import kong4j.util.U;

/** The saml plugin: signs visitors in through a SAML 2.0 identity provider. */
final class SamlPlugin implements Plugin.Accesser {
    private final Saml base;
    private final String acsPath, anonymous, cookieName, sessionSecret, groupsAttr;
    private final long ttl;
    private volatile Codec codec;

    private SamlPlugin(Cfg cfg) throws Exception {
        base = Saml.create(config(cfg));
        acsPath = cfg.str("assertion_consumer_path");
        anonymous = cfg.str("anonymous");
        cookieName = cfg.str("session_cookie_name");
        sessionSecret = cfg.str("session_secret");
        groupsAttr = cfg.str("groups_attribute");
        ttl = (long) cfg.dbl("session_absolute_timeout");
    }

    private static Saml.Config config(Cfg cfg) {
        return new Saml.Config(cfg.str("issuer"), "http://placeholder.invalid/acs", cfg.str("idp_sso_url"), cfg.str("idp_entity_id"), cfg.str("idp_certificate"),
            cfg.str("nameid_format"), cfg.str("request_signing_certificate"), cfg.str("request_signing_key"));
    }

    private Codec sealer() {
        Codec c = codec;
        if (c == null) codec = c = new Codec(sessionSecret.isEmpty() ? Plugins.nodeSecret.get() + ":saml" : sessionSecret);
        return c;
    }

    @Override
    public void access(Ctx c) throws Exception {
        if (!anonymous.isEmpty() && c.authenticated()) return;
        boolean secure = c.scheme.equals("https");
        String pendingCookie = cookieName + "_request";
        String prefix = c.matchedPath.replaceAll("/+$", "");
        String acs = prefix + acsPath, acsUrl = c.scheme + "://" + c.host + acs;

        if (c.method.equals("POST") && c.path.equals(acs)) {
            Map<String, Object> pending = sealer().open(Codec.readCookie(c::cookie, pendingCookie));
            List<String> ids = pending == null ? List.of() : List.of(U.strOr(pending.get("i"), ""));
            Saml.Identity ident;
            try {
                ident = base.forAcs(acsUrl).finish(SamlForm.field(c.body.readNBytes(4 << 20), "SAMLResponse"), ids);
            } catch (Saml.Rejected | IllegalArgumentException e) {
                c.exit(401, U.obj("message", "Unauthorized", "error", e.getMessage()));
                return;
            }
            Map<String, Object> sess = new LinkedHashMap<>();
            sess.put("n", ident.nameId());
            Map<String, Object> attrs = new LinkedHashMap<>();
            ident.attributes().forEach((k, v) -> attrs.put(k, new ArrayList<Object>(v)));
            sess.put("a", attrs);
            String target = pending == null ? "" : U.strOr(pending.get("u"), "");
            if (target.isEmpty()) target = c.scheme + "://" + c.host + prefix + "/";
            Exit e = c.exit(302, null);
            e.headers.set("Location", target);
            e.headers.set("Cache-Control", "no-store");
            Codec.clearCookie(e.headers, pendingCookie, Codec.CookieOpts.of(secure, -1));
            Codec.setCookie(e.headers, cookieName, sealer().seal(sess, ttl), Codec.CookieOpts.of(secure, (int) ttl));
            return;
        }

        Map<String, Object> sess = sealer().open(Codec.readCookie(c::cookie, cookieName));
        String nameId = sess == null ? null : U.str(sess.get("n"));
        if (nameId != null && !nameId.isEmpty()) {
            Map<String, Object> consumer = c.data.by("consumers", "username", nameId);
            if (consumer == null) consumer = c.data.by("consumers", "custom_id", nameId);
            if (consumer != null) {
                c.authenticate(consumer, null, nameId);
            } else {
                c.headers.set("X-Credential-Identifier", nameId);
                c.credId = nameId;
            }
            if (!groupsAttr.isEmpty()) c.groups = U.strings(U.rec(sess, "a").get(groupsAttr));
            return;
        }

        if (!anonymous.isEmpty()) {
            Plugins.unauthorized(c, anonymous, 401, "Unauthorized", "");
            return;
        }
        Saml.Start start;
        try {
            start = base.forAcs(acsUrl).start(Codec.randomToken(12));
        } catch (Exception e) {
            c.exit(500, "An unexpected error occurred");
            return;
        }
        boolean nav = c.method.equals("GET") || c.method.equals("HEAD");
        Map<String, Object> pending = U.obj("i", start.requestId(), "u", nav ? c.scheme + "://" + c.host + c.requestUri() : "");
        Exit e = c.exit(302, null);
        e.headers.set("Location", start.redirect());
        e.headers.set("Cache-Control", "no-store");
        // The IdP posts back cross-site, so the cookie must be SameSite=None.
        // Browsers only allow that over HTTPS; over plain HTTP the attribute is
        // left out, which browsers still send on a POST shortly after it was set.
        Codec.setCookie(e.headers, pendingCookie, sealer().seal(pending, 600), Codec.CookieOpts.of(secure, 600).withSameSite("None"));
    }

    static void register() {
        Plugin.register(new Plugin.Def("saml", 1010).noConsumer().fields(
            str("assertion_consumer_path").req().help("Path (relative to the route) the IdP posts the SAML response to, e.g. /consume"),
            str("idp_sso_url").req(), str("idp_certificate").req().help("IdP signing certificate (PEM or base64)"),
            str("issuer").req().help("Entity ID of this service provider"),
            str("idp_entity_id").help("kong4j extension: reject assertions from any other issuer"),
            str("nameid_format").def("EmailAddress").oneOf("Unspecified", "EmailAddress", "Persistent", "Transient"),
            str("request_signing_key").secret(), str("request_signing_certificate"), str("anonymous"), str("session_secret").secret(),
            str("session_cookie_name").def("session"), num("session_absolute_timeout").def(86400),
            str("groups_attribute").help("kong4j extension: assertion attribute exposed as authenticated groups (for the acl plugin)")
        ).validate(m -> {
            Cfg c = new Cfg(m);
            if (!c.str("assertion_consumer_path").startsWith("/")) return U.obj("assertion_consumer_path", "should start with: /");
            try {
                Saml.create(config(c));
                return null;
            } catch (Exception e) {
                return U.obj("@entity", U.arr(e.getMessage()));
            }
        }).factory((e, cfg) -> new SamlPlugin(cfg)));
    }
}
