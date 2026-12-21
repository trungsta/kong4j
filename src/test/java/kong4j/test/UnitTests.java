package kong4j.test;

import static kong4j.test.T.*;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import kong4j.admin.Body;
import kong4j.sso.Codec;
import kong4j.sso.Jwt;
import kong4j.util.Json;
import kong4j.util.Pem;
import kong4j.util.U;

final class UnitTests {
    private UnitTests() {}

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private static String jws(String alg, Signature s, KeyPair kp, String payload) throws Exception {
        String signed = B64.encodeToString(("{\"alg\":\"" + alg + "\"}").getBytes()) + "." + B64.encodeToString(payload.getBytes());
        s.initSign(kp.getPrivate());
        s.update(signed.getBytes(StandardCharsets.US_ASCII));
        return signed + "." + B64.encodeToString(s.sign());
    }

    static void all() throws Exception {
        // JSON round trip.
        String src = "{\"a\":[1,2.5,true,null,\"x\\n\\u00e9\"],\"b\":{\"c\":-3e2}}";
        expect("json", Json.write(Json.parse(src)), "{\"a\":[1,2.5,true,null,\"x\\né\"],\"b\":{\"c\":-300}}");
        for (String bad : new String[] {"{", "[1,]", "{\"a\":}", "nul", "1 2"}) {
            try {
                Json.parse(bad);
                throw new AssertionError("accepted invalid JSON: " + bad);
            } catch (Json.ParseException expected) {
                // good
            }
        }
        expect("yaml", Json.write(Body.parseConfig("a: 1\nb: [x, {c: true}]\n")), "{\"a\":1,\"b\":[\"x\",{\"c\":true}]}");

        // Every JWS family verifies, and only with the right key.
        KeyPairGenerator ecg = KeyPairGenerator.getInstance("EC");
        ecg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ec = ecg.generateKeyPair(), ec2 = ecg.generateKeyPair();
        String es = jws("ES256", Signature.getInstance("SHA256withECDSAinP1363Format"), ec, "{\"sub\":\"e\"}");
        Jwt.parse(es).verify(ec.getPublic());
        ECPublicKey ep = (ECPublicKey) ec.getPublic();
        Jwt.parse(es).verify(Jwt.jwk(U.obj("kty", "EC", "crv", "P-256", "x", B64.encodeToString(fixed(ep.getW().getAffineX().toByteArray(), 32)),
            "y", B64.encodeToString(fixed(ep.getW().getAffineY().toByteArray(), 32)))));
        rejects("wrong ec key", es, ec2.getPublic());
        KeyPair rsa = cert("r", true).keys();
        Signature pss = Signature.getInstance("RSASSA-PSS");
        pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        Jwt.parse(jws("PS256", pss, rsa, "{}")).verify(rsa.getPublic());
        KeyPair ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String edTok = jws("EdDSA", Signature.getInstance("Ed25519"), ed, "{}");
        Jwt.parse(edTok).verify(ed.getPublic());
        rejects("eddsa with rsa key", edTok, rsa.getPublic());
        String hs = Jwt.sign("HS256", "", "secret".getBytes(), Map.of("a", 1.0));
        Jwt.parse(hs).verify("secret".getBytes());
        rejects("wrong secret", hs, "other".getBytes());
        rejects("hmac token against a public key", hs, rsa.getPublic());
        rejects("rsa token against a secret", Jwt.sign("RS256", "", rsa.getPrivate(), Map.of()), "secret".getBytes());

        // PEM: PKCS#8, PKCS#1 and SEC1 private keys.
        Cert r = cert("pem.test", true), e = cert("pem.test", false);
        Pem.keyPair(r.certPem(), r.keyPem());
        byte[] p8 = r.keys().getPrivate().getEncoded();
        Pem.keyPair(r.certPem(), Pem.encode("RSA PRIVATE KEY", Arrays.copyOfRange(p8, 26, p8.length)));
        byte[] e8 = e.keys().getPrivate().getEncoded();
        Pem.keyPair(e.certPem(), Pem.encode("EC PRIVATE KEY", sec1(e8)));
        try {
            Pem.keyPair(r.certPem(), e.keyPem());
            throw new AssertionError("accepted a key that does not match the certificate");
        } catch (IllegalArgumentException expected) {
            // good
        }

        // Sealed cookies: round trip, tampering, wrong secret, expiry.
        Codec codec = new Codec("s3cret");
        String sealed = codec.seal(U.obj("user", "alice"), 60);
        expect("seal", codec.open(sealed).get("user"), "alice");
        expect("other secret", new Codec("other").open(sealed), null);
        char flip = sealed.charAt(20) == 'A' ? 'B' : 'A';
        expect("tampered", codec.open(sealed.substring(0, 20) + flip + sealed.substring(21)), null);
        expect("expired", codec.open(codec.seal(U.obj("user", "alice"), -5)), null);
        expect("garbage", codec.open("not-a-session"), null);
    }

    private static byte[] fixed(byte[] b, int n) {
        byte[] out = new byte[n];
        int take = Math.min(n, b.length);
        System.arraycopy(b, b.length - take, out, n - take, take);
        return out;
    }

    /** Extracts the SEC1 structure from a PKCS#8 EC key (the last OCTET STRING). */
    private static byte[] sec1(byte[] p8) {
        for (int i = 0; i < p8.length - 2; i++) {
            if (p8[i] == 0x04 && (p8[i + 1] & 0xff) == p8.length - i - 2 && p8[i + 2] == 0x30) return Arrays.copyOfRange(p8, i + 2, p8.length);
        }
        throw new AssertionError("no SEC1 key found");
    }

    private static void rejects(String what, String token, Object key) throws Exception {
        try {
            Jwt.parse(token).verify(key);
        } catch (Jwt.Invalid expected) {
            return;
        }
        throw new AssertionError(what + ": signature was accepted");
    }
}
