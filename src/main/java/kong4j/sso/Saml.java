package kong4j.sso;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.Deflater;

import javax.xml.XMLConstants;
import javax.xml.crypto.KeySelector;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import kong4j.util.Pem;

/**
 * A SAML 2.0 service provider (SP-initiated; HTTP-Redirect binding for the
 * request, HTTP-POST binding for the response), built on the JDK's XML
 * signature support.
 */
public final class Saml {
    public static final class Rejected extends Exception {
        public Rejected(String m) { super(m, null, false, false); }
    }

    public record Config(String entityId, String acsUrl, String idpSsoUrl, String idpEntityId, String idpCertificate, String nameIdFormat,
                         String certificate, String key) {}

    public record Identity(String nameId, Map<String, List<String>> attributes) {}

    public record Start(String redirect, String requestId) {}

    static final String NS_P = "urn:oasis:names:tc:SAML:2.0:protocol";
    static final String NS_A = "urn:oasis:names:tc:SAML:2.0:assertion";
    static final String NS_DS = "http://www.w3.org/2000/09/xmldsig#";
    private static final long SKEW_SECONDS = 180;
    private static final Set<String> TRANSFORMS = Set.of(Transform.ENVELOPED, "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments");
    private static final Map<String, String> FORMATS = Map.of(
        "", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        "Unspecified", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        "EmailAddress", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        "Persistent", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        "Transient", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient");

    private final Config cfg;
    private final String acs;
    private final PublicKey idpKey;
    private final PrivateKey signingKey;
    private final Map<String, Long> replay; // assertion id -> expiry (epoch seconds)

    private Saml(Config cfg, String acs, PublicKey idpKey, PrivateKey signingKey, Map<String, Long> replay) {
        this.cfg = cfg;
        this.acs = acs;
        this.idpKey = idpKey;
        this.signingKey = signingKey;
        this.replay = replay;
    }

    /** Validates the configuration and builds a service provider. */
    public static Saml create(Config cfg) throws Exception {
        checkUrl(cfg.acsUrl(), "assertion consumer URL");
        if (cfg.idpSsoUrl() == null || cfg.idpSsoUrl().isEmpty()) throw new IllegalArgumentException("idp_sso_url is required");
        checkUrl(cfg.idpSsoUrl(), "idp_sso_url");
        String c = cfg.idpCertificate() == null ? "" : cfg.idpCertificate().trim();
        X509Certificate cert;
        try {
            if (c.contains("BEGIN CERTIFICATE")) {
                cert = Pem.certificates(c).get(0);
            } else {
                byte[] der = Base64.getDecoder().decode(c.replaceAll("\\s", ""));
                cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
            }
        } catch (Exception e) {
            throw new IllegalArgumentException("idp certificate is neither PEM nor base64 DER");
        }
        PrivateKey key = null;
        if (cfg.key() != null && !cfg.key().isEmpty()) {
            try {
                key = cfg.certificate() != null && !cfg.certificate().isEmpty() ? Pem.keyPair(cfg.certificate(), cfg.key()).key() : Pem.privateKey(cfg.key());
            } catch (Exception e) {
                throw new IllegalArgumentException("request signing key pair: " + e.getMessage());
            }
        }
        return new Saml(cfg, cfg.acsUrl(), cert.getPublicKey(), key, new ConcurrentHashMap<>());
    }

    private static void checkUrl(String u, String what) {
        try {
            URI uri = URI.create(u);
            if (uri.getHost() == null) throw new IllegalArgumentException();
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("invalid " + what + " \"" + u + "\"");
        }
    }

    /** A copy that answers on a different assertion consumer URL, sharing the replay cache. */
    public Saml forAcs(String acsUrl) {
        checkUrl(acsUrl, "assertion consumer URL");
        return new Saml(cfg, acsUrl, idpKey, signingKey, replay);
    }

    private static String xml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

    private String format() { return FORMATS.getOrDefault(cfg.nameIdFormat() == null ? "" : cfg.nameIdFormat(), cfg.nameIdFormat()); }

    /** Builds the redirect to the IdP. The returned request id must be presented again to finish (keep it in a sealed cookie). */
    public Start start(String relayState) throws Exception {
        String id = "id-" + Codec.randomToken(20).replace('-', 'a').replace('_', 'b');
        String req = "<samlp:AuthnRequest xmlns:samlp=\"" + NS_P + "\" xmlns:saml=\"" + NS_A + "\" ID=\"" + id + "\" Version=\"2.0\" IssueInstant=\""
            + Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS) + "\" Destination=\"" + xml(cfg.idpSsoUrl()) + "\" AssertionConsumerServiceURL=\"" + xml(acs)
            + "\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"><saml:Issuer>" + xml(cfg.entityId()) + "</saml:Issuer>"
            + "<samlp:NameIDPolicy Format=\"" + xml(format()) + "\" AllowCreate=\"true\"/></samlp:AuthnRequest>";
        Deflater d = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        d.setInput(req.getBytes(StandardCharsets.UTF_8));
        d.finish();
        ByteArrayOutputStream z = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        while (!d.finished()) z.write(buf, 0, d.deflate(buf));
        d.end();
        String query = "SAMLRequest=" + enc(Base64.getEncoder().encodeToString(z.toByteArray()));
        if (relayState != null && !relayState.isEmpty()) query += "&RelayState=" + enc(relayState);
        if (signingKey != null) {
            boolean rsa = signingKey.getAlgorithm().equals("RSA");
            query += "&SigAlg=" + enc(rsa ? "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" : "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256");
            Signature s = Signature.getInstance(Pem.signatureAlgorithm(signingKey));
            s.initSign(signingKey);
            s.update(query.getBytes(StandardCharsets.UTF_8));
            query += "&Signature=" + enc(Base64.getEncoder().encodeToString(s.sign()));
        }
        return new Start(cfg.idpSsoUrl() + (cfg.idpSsoUrl().contains("?") ? "&" : "?") + query, id);
    }

    private static List<Element> children(Element parent, String ns, String local) {
        List<Element> out = new ArrayList<>();
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e && local.equals(e.getLocalName()) && ns.equals(e.getNamespaceURI())) out.add(e);
        }
        return out;
    }

    private static Element child(Element parent, String ns, String local) {
        List<Element> l = children(parent, ns, local);
        return l.isEmpty() ? null : l.get(0);
    }

    private static String text(Element e) { return e == null ? "" : e.getTextContent().trim(); }

    /** Verifies the enveloped signature of owner (a Response or Assertion) with the configured IdP key. */
    private boolean verifySignature(Element owner) throws Rejected {
        Element sigEl = child(owner, NS_DS, "Signature");
        if (sigEl == null) return false;
        try {
            DOMValidateContext ctx = new DOMValidateContext(KeySelector.singletonKeySelector(idpKey), sigEl);
            ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
            XMLSignature sig = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
            List<Reference> refs = sig.getSignedInfo().getReferences();
            // The signature must cover exactly the element it sits in, so that
            // what was signed is what we read (no signature wrapping).
            if (refs.size() != 1 || !("#" + owner.getAttribute("ID")).equals(refs.get(0).getURI())) throw new Rejected("signature does not cover its parent element");
            for (Object t : refs.get(0).getTransforms()) {
                if (!TRANSFORMS.contains(((Transform) t).getAlgorithm())) throw new Rejected("signature uses a transform that is not allowed");
            }
            if (!sig.validate(ctx)) throw new Rejected("invalid signature");
            return true;
        } catch (Rejected e) {
            throw e;
        } catch (Exception e) {
            throw new Rejected("invalid signature: " + e.getMessage());
        }
    }

    private static Instant instant(String s, String what) throws Rejected {
        try {
            return Instant.parse(s);
        } catch (RuntimeException e) {
            throw new Rejected("invalid " + what);
        }
    }

    /**
     * Validates a base64 SAMLResponse posted to the ACS URL: signature against
     * the configured IdP certificate, destination, audience, validity window,
     * InResponseTo and replay.
     */
    public Identity finish(String samlResponse, List<String> requestIds) throws Rejected {
        byte[] raw;
        try {
            raw = Base64.getMimeDecoder().decode(samlResponse == null ? "" : samlResponse);
        } catch (IllegalArgumentException e) {
            throw new Rejected("missing or malformed SAMLResponse");
        }
        if (raw.length == 0 || raw.length > (4 << 20)) throw new Rejected("missing or malformed SAMLResponse");
        Document doc;
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            f.setXIncludeAware(false);
            f.setExpandEntityReferences(false);
            javax.xml.parsers.DocumentBuilder builder = f.newDocumentBuilder();
            builder.setErrorHandler(new org.xml.sax.helpers.DefaultHandler() {
                @Override
                public void fatalError(org.xml.sax.SAXParseException e) throws org.xml.sax.SAXException { throw e; }
            });
            doc = builder.parse(new ByteArrayInputStream(raw));
        } catch (Exception e) {
            throw new Rejected("malformed SAMLResponse");
        }
        Element resp = doc.getDocumentElement();
        if (!"Response".equals(resp.getLocalName()) || !NS_P.equals(resp.getNamespaceURI())) throw new Rejected("not a SAML response");

        // Exactly one assertion, directly inside the response; unique IDs.
        NodeList all = doc.getElementsByTagNameNS("*", "*");
        Set<String> ids = new HashSet<>();
        int assertions = 0;
        for (int i = 0; i < all.getLength(); i++) {
            Element e = (Element) all.item(i);
            if (e.hasAttribute("ID") && !ids.add(e.getAttribute("ID"))) throw new Rejected("duplicate ID in response");
            if (NS_A.equals(e.getNamespaceURI()) && "Assertion".equals(e.getLocalName())) assertions++;
            if (NS_A.equals(e.getNamespaceURI()) && "EncryptedAssertion".equals(e.getLocalName())) throw new Rejected("encrypted assertions are not supported");
        }
        Element assertion = child(resp, NS_A, "Assertion");
        if (assertion == null || assertions != 1) throw new Rejected("response must contain exactly one assertion");
        if (resp.getAttribute("ID").isEmpty() || assertion.getAttribute("ID").isEmpty()) throw new Rejected("missing ID");
        resp.setIdAttribute("ID", true);
        assertion.setIdAttribute("ID", true);

        boolean responseSigned = verifySignature(resp);
        boolean assertionSigned = verifySignature(assertion);
        if (!responseSigned && !assertionSigned) throw new Rejected("response is not signed");

        Element status = child(resp, NS_P, "Status");
        Element code = status == null ? null : child(status, NS_P, "StatusCode");
        if (code == null || !"urn:oasis:names:tc:SAML:2.0:status:Success".equals(code.getAttribute("Value"))) throw new Rejected("the identity provider reported a failure");
        if (resp.hasAttribute("Destination") && !acs.equals(resp.getAttribute("Destination"))) throw new Rejected("response destination does not match");
        String issuer = text(child(assertion, NS_A, "Issuer"));
        Element respIssuer = child(resp, NS_A, "Issuer");
        if (respIssuer != null && !text(respIssuer).equals(issuer)) throw new Rejected("issuer mismatch");
        if (cfg.idpEntityId() != null && !cfg.idpEntityId().isEmpty() && !cfg.idpEntityId().equals(issuer)) throw new Rejected("unexpected issuer");
        String inResponseTo = resp.getAttribute("InResponseTo");
        if (inResponseTo.isEmpty() || requestIds == null || !requestIds.contains(inResponseTo)) throw new Rejected("response does not answer a login started here");

        Instant now = Instant.now();
        Element subject = child(assertion, NS_A, "Subject");
        if (subject == null) throw new Rejected("assertion has no subject");
        String nameId = text(child(subject, NS_A, "NameID"));
        if (nameId.isEmpty()) throw new Rejected("assertion has no NameID");
        boolean confirmed = false;
        for (Element sc : children(subject, NS_A, "SubjectConfirmation")) {
            if (!"urn:oasis:names:tc:SAML:2.0:cm:bearer".equals(sc.getAttribute("Method"))) continue;
            Element data = child(sc, NS_A, "SubjectConfirmationData");
            if (data == null || !acs.equals(data.getAttribute("Recipient"))) continue;
            if (!requestIds.contains(data.getAttribute("InResponseTo"))) continue;
            if (!instant(data.getAttribute("NotOnOrAfter"), "NotOnOrAfter").isAfter(now.minusSeconds(SKEW_SECONDS))) continue;
            confirmed = true;
        }
        if (!confirmed) throw new Rejected("no valid bearer subject confirmation");

        Instant expires = now.plusSeconds(600);
        Element cond = child(assertion, NS_A, "Conditions");
        if (cond == null) throw new Rejected("assertion has no conditions");
        if (cond.hasAttribute("NotBefore") && instant(cond.getAttribute("NotBefore"), "NotBefore").isAfter(now.plusSeconds(SKEW_SECONDS))) throw new Rejected("assertion is not valid yet");
        if (cond.hasAttribute("NotOnOrAfter")) {
            expires = instant(cond.getAttribute("NotOnOrAfter"), "NotOnOrAfter");
            if (!expires.isAfter(now.minusSeconds(SKEW_SECONDS))) throw new Rejected("assertion has expired");
        }
        List<Element> restrictions = children(cond, NS_A, "AudienceRestriction");
        if (restrictions.isEmpty()) throw new Rejected("assertion has no audience restriction");
        for (Element ar : restrictions) {
            boolean ok = false;
            for (Element aud : children(ar, NS_A, "Audience")) ok |= text(aud).equals(cfg.entityId());
            if (!ok) throw new Rejected("assertion is for a different audience");
        }

        long nowSec = now.getEpochSecond();
        if (replay.size() > 10_000) replay.values().removeIf(exp -> exp < nowSec);
        Long seen = replay.putIfAbsent(assertion.getAttribute("ID"), expires.getEpochSecond() + SKEW_SECONDS);
        if (seen != null && seen >= nowSec) throw new Rejected("assertion was already used");

        Map<String, List<String>> attrs = new LinkedHashMap<>();
        for (Element st : children(assertion, NS_A, "AttributeStatement")) {
            for (Element a : children(st, NS_A, "Attribute")) {
                List<String> values = new ArrayList<>();
                for (Element v : children(a, NS_A, "AttributeValue")) values.add(text(v));
                for (String name : new String[] {a.getAttribute("Name"), a.getAttribute("FriendlyName")}) {
                    if (!name.isEmpty()) attrs.computeIfAbsent(name, k -> new ArrayList<>()).addAll(values);
                }
            }
        }
        return new Identity(nameId, attrs);
    }

    /** The SP metadata document. */
    public String metadata() {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"" + xml(cfg.entityId()) + "\">\n"
            + "  <SPSSODescriptor AuthnRequestsSigned=\"" + (signingKey != null) + "\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"" + NS_P + "\">\n"
            + "    <NameIDFormat>" + xml(format()) + "</NameIDFormat>\n"
            + "    <AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"" + xml(acs) + "\" index=\"1\"/>\n"
            + "  </SPSSODescriptor>\n</EntityDescriptor>\n";
    }
}
