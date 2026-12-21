package kong4j.test;

import static kong4j.test.T.*;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Inflater;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import kong4j.plugin.Ctx;
import kong4j.sso.Codec;
import kong4j.sso.Jwt;
import kong4j.util.Hdr;
import kong4j.util.Http;
import kong4j.util.U;

/** Identity providers for tests. */
final class Idp {
    private Idp() {}

    /** A small OpenID Connect provider. */
    static final class OidcIdp implements AutoCloseable {
        final HttpServer server;
        final String url;
        final Cert keys = cert("idp", true);
        final Map<String, Map<String, List<String>>> codes = new ConcurrentHashMap<>();
        volatile String user = "alice@example.com", scope = "openid read";
        volatile List<String> groups = List.of("gateway-admins");
        volatile int logins;

        OidcIdp() throws Exception {
            server = serve(this::handle);
            url = T.url(server);
        }

        @Override
        public void close() { server.stop(0); }

        String sign(Map<String, Object> claims) { return Jwt.sign("RS256", "k1", keys.keys().getPrivate(), claims); }

        /** Issues an access token; extra overrides claims (alternating keys and values). */
        String token(String sub, Object... extra) {
            Map<String, Object> claims = U.obj("iss", url, "sub", sub, "aud", "orders-api", "scope", scope, "groups", new ArrayList<Object>(groups),
                "preferred_username", sub, "exp", System.currentTimeMillis() / 1000 + 300);
            claims.putAll(U.obj(extra));
            return sign(claims);
        }

        private static String[] basic(HttpExchange ex) {
            String a = ex.getRequestHeaders().getFirst("Authorization");
            if (a == null || !a.startsWith("Basic ")) return new String[] {"", ""};
            String[] p = new String(Base64.getDecoder().decode(a.substring(6)), StandardCharsets.UTF_8).split(":", 2);
            return p.length == 2 ? p : new String[] {p[0], ""};
        }

        private void handle(HttpExchange ex) throws java.io.IOException {
            try {
                String path = ex.getRequestURI().getPath();
                Map<String, List<String>> q = Ctx.parseQuery(ex.getRequestURI().getRawQuery());
                Map<String, List<String>> form = Ctx.parseQuery(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                java.util.function.BiFunction<Map<String, List<String>>, String, String> one = (m, k) -> m.containsKey(k) ? m.get(k).get(0) : "";
                String[] client = basic(ex);
                switch (path) {
                    case "/.well-known/openid-configuration" -> Http.json(ex, 200, null, U.obj("issuer", url, "authorization_endpoint", url + "/authorize",
                        "token_endpoint", url + "/token", "jwks_uri", url + "/jwks", "introspection_endpoint", url + "/introspect", "end_session_endpoint", url + "/logout"));
                    case "/jwks" -> Http.json(ex, 200, null, U.obj("keys", U.arr(Jwt.rsaJwk((RSAPublicKey) keys.keys().getPublic(), "k1"))));
                    case "/authorize" -> {
                        if (!one.apply(q, "client_id").equals("gateway") || !one.apply(q, "response_type").equals("code") || !one.apply(q, "code_challenge_method").equals("S256")) {
                            Http.json(ex, 400, null, U.obj("error", "bad authorization request"));
                            return;
                        }
                        String code = Codec.randomToken(12);
                        codes.put(code, q);
                        logins++;
                        Hdr h = new Hdr();
                        String back = one.apply(q, "redirect_uri");
                        h.set("Location", back + (back.contains("?") ? "&" : "?") + form("code", code, "state", one.apply(q, "state")));
                        Http.send(ex, 302, h, null);
                    }
                    case "/token" -> {
                        switch (one.apply(form, "grant_type")) {
                            case "authorization_code" -> {
                                Map<String, List<String>> aq = codes.remove(one.apply(form, "code"));
                                if (aq == null || !client[0].equals("gateway") || !client[1].equals("gw-secret")
                                    || !one.apply(aq, "redirect_uri").equals(one.apply(form, "redirect_uri"))
                                    || !Codec.pkceChallenge(one.apply(form, "code_verifier")).equals(one.apply(aq, "code_challenge"))) {
                                    Http.json(ex, 400, null, U.obj("error", "invalid_grant"));
                                    return;
                                }
                                Http.json(ex, 200, null, U.obj("access_token", token(user), "token_type", "Bearer", "expires_in", 300,
                                    "id_token", sign(U.obj("iss", url, "sub", "u-1", "aud", "gateway", "nonce", one.apply(aq, "nonce"), "email", user,
                                        "groups", new ArrayList<Object>(groups), "exp", System.currentTimeMillis() / 1000 + 300))));
                            }
                            case "client_credentials" -> {
                                if (!client[0].equals("svc") || !client[1].equals("svc-secret")) {
                                    Http.json(ex, 401, null, U.obj("error", "invalid_client"));
                                    return;
                                }
                                Http.json(ex, 200, null, U.obj("access_token", token("svc"), "token_type", "Bearer", "expires_in", 300));
                            }
                            default -> Http.json(ex, 400, null, U.obj("error", "unsupported_grant_type"));
                        }
                    }
                    case "/introspect" -> {
                        if (!client[0].equals("gateway") || !client[1].equals("gw-secret")) {
                            Http.json(ex, 401, null, U.obj("error", "invalid_client"));
                        } else if (one.apply(form, "token").equals("opaque-good")) {
                            Http.json(ex, 200, null, U.obj("active", true, "sub", "opaque-user", "scope", "openid read", "exp", System.currentTimeMillis() / 1000 + 60));
                        } else {
                            Http.json(ex, 200, null, U.obj("active", false));
                        }
                    }
                    default -> Http.json(ex, 404, null, U.obj("error", "not found"));
                }
            } finally {
                ex.close();
            }
        }
    }

    /** What a service provider asked for. */
    record AuthnRequest(String id, String acs, String issuer) {}

    /** A SAML 2.0 identity provider that signs assertions with XML DSig. */
    static final class SamlIdp implements AutoCloseable {
        final HttpServer server;
        final String url, entityId;
        final Cert cert;
        volatile String nameId = "carol@example.com";
        volatile AuthnRequest last;

        SamlIdp() throws Exception {
            cert = T.cert("saml-idp", true);
            server = serve(this::handle);
            url = T.url(server);
            entityId = url + "/metadata";
        }

        @Override
        public void close() { server.stop(0); }

        private void handle(HttpExchange ex) throws java.io.IOException {
            try {
                String raw = Ctx.parseQuery(ex.getRequestURI().getRawQuery()).get("SAMLRequest").get(0);
                Inflater inf = new Inflater(true);
                inf.setInput(Base64.getDecoder().decode(raw));
                byte[] buf = new byte[1 << 16];
                String xml = new String(buf, 0, inf.inflate(buf), StandardCharsets.UTF_8);
                last = new AuthnRequest(attr(xml, "ID"), attr(xml, "AssertionConsumerServiceURL"), xml.replaceAll("(?s).*<saml:Issuer>(.*?)</saml:Issuer>.*", "$1"));
                String page = "<html><body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"" + last.acs() + "\">"
                    + "<input type=\"hidden\" name=\"SAMLResponse\" value=\"" + response(last, null) + "\"/></form></body></html>";
                Hdr h = new Hdr();
                h.set("Content-Type", "text/html");
                Http.send(ex, 200, h, page.getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                throw new java.io.IOException(e);
            } finally {
                ex.close();
            }
        }

        private static String attr(String xml, String name) {
            Matcher m = Pattern.compile(" " + name + "=\"([^\"]*)\"").matcher(xml);
            return m.find() ? m.group(1) : "";
        }

        /** Options for crafting responses, including ones a real IdP would never send. */
        static final class Opts {
            String nameIdXml, audience, recipient, destination, inResponseTo;
            long validForSeconds = 300;
            boolean sign = true;
            PrivateKey key;
            /** Runs on the document after signing. */
            Consumer<Document> after;
        }

        static Document parse(String xml) throws Exception {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            return f.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        }

        static String serialize(Document doc) throws Exception {
            Transformer t = TransformerFactory.newInstance().newTransformer();
            t.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
            StringWriter w = new StringWriter();
            t.transform(new DOMSource(doc), new StreamResult(w));
            return w.toString();
        }

        /** The unsigned response document as text. */
        String xml(AuthnRequest req, Opts o) {
            Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
            String until = now.plusSeconds(o.validForSeconds).toString();
            String a = "urn:oasis:names:tc:SAML:2.0:assertion", p = "urn:oasis:names:tc:SAML:2.0:protocol";
            String inResponseTo = o.inResponseTo != null ? o.inResponseTo : req.id();
            return "<samlp:Response xmlns:samlp=\"" + p + "\" xmlns:saml=\"" + a + "\" ID=\"r" + Codec.randomToken(12) + "\" Version=\"2.0\" IssueInstant=\"" + now
                + "\" Destination=\"" + (o.destination != null ? o.destination : req.acs()) + "\" InResponseTo=\"" + inResponseTo + "\">"
                + "<saml:Issuer>" + entityId + "</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
                + "<saml:Assertion ID=\"a" + Codec.randomToken(12) + "\" Version=\"2.0\" IssueInstant=\"" + now + "\"><saml:Issuer>" + entityId + "</saml:Issuer>"
                + "<saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">" + (o.nameIdXml != null ? o.nameIdXml : nameId) + "</saml:NameID>"
                + "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"" + inResponseTo
                + "\" Recipient=\"" + (o.recipient != null ? o.recipient : req.acs()) + "\" NotOnOrAfter=\"" + until + "\"/></saml:SubjectConfirmation></saml:Subject>"
                + "<saml:Conditions NotBefore=\"" + now.minusSeconds(o.validForSeconds < 0 ? 7200 : 60) + "\" NotOnOrAfter=\"" + until + "\"><saml:AudienceRestriction><saml:Audience>"
                + (o.audience != null ? o.audience : req.issuer()) + "</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
                + "<saml:AuthnStatement AuthnInstant=\"" + now + "\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
                + "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
                + "<saml:AttributeStatement><saml:Attribute Name=\"groups\"><saml:AttributeValue>ops</saml:AttributeValue>"
                + "<saml:AttributeValue>gateway-admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>";
        }

        /** A base64 SAMLResponse answering req, with its assertion signed. */
        String response(AuthnRequest req, Opts o) throws Exception {
            if (o == null) o = new Opts();
            Document doc = parse(xml(req, o));
            Element assertion = (Element) doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion").item(0);
            if (o.sign) {
                assertion.setIdAttribute("ID", true);
                XMLSignatureFactory fac = XMLSignatureFactory.getInstance("DOM");
                Reference ref = fac.newReference("#" + assertion.getAttribute("ID"), fac.newDigestMethod(DigestMethod.SHA256, null),
                    List.of(fac.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null), fac.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)),
                    null, null);
                SignedInfo si = fac.newSignedInfo(fac.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
                    fac.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null), List.of(ref));
                DOMSignContext ctx = new DOMSignContext(o.key != null ? o.key : cert.keys().getPrivate(), assertion, assertion.getFirstChild().getNextSibling());
                fac.newXMLSignature(si, null).sign(ctx);
            }
            if (o.after != null) o.after.accept(doc);
            return Base64.getEncoder().encodeToString(serialize(doc).getBytes(StandardCharsets.UTF_8));
        }
    }

    /** Extracts the auto-submitting form an IdP answers with: {action, SAMLResponse}. */
    static String[] samlForm(String page) {
        Matcher a = Pattern.compile("action=\"([^\"]+)\"").matcher(page), v = Pattern.compile("name=\"SAMLResponse\" value=\"([^\"]*)\"").matcher(page);
        if (!a.find() || !v.find()) throw new AssertionError("no SAML form in the IdP's answer: " + page.substring(0, Math.min(300, page.length())));
        return new String[] {a.group(1), v.group(1)};
    }

}
