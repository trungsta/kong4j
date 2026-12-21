package kong4j.sso;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import kong4j.util.Json;
import kong4j.util.U;

/** A parsed (not yet verified) compact JWS, plus JWK handling. */
public final class Jwt {
    public static final class Invalid extends Exception {
        public Invalid(String m) { super(m, null, false, false); }
    }

    private static final Base64.Decoder DEC = Base64.getUrlDecoder();
    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();

    public final String raw;
    public final Map<String, Object> header, claims;
    private final String signed;
    private final byte[] sig;

    private Jwt(String raw, Map<String, Object> header, Map<String, Object> claims, String signed, byte[] sig) {
        this.raw = raw;
        this.header = header;
        this.claims = claims;
        this.signed = signed;
        this.sig = sig;
    }

    static byte[] b64(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '=') end--;
        return DEC.decode(s.substring(0, end));
    }

    /** Splits and decodes a compact JWS without verifying it. */
    public static Jwt parse(String tok) throws Invalid {
        String[] parts = tok.split("\\.", -1);
        if (parts.length != 3) throw new Invalid("token is not a JWS in compact form");
        Map<String, Object> header, claims;
        try {
            header = Json.parseObject(new String(b64(parts[0]), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new Invalid("invalid JOSE header");
        }
        try {
            claims = Json.parseObject(new String(b64(parts[1]), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new Invalid("invalid JSON");
        }
        byte[] sig;
        try {
            sig = b64(parts[2]);
        } catch (RuntimeException e) {
            throw new Invalid("invalid signature encoding");
        }
        return new Jwt(tok, header, claims, parts[0] + "." + parts[1], sig);
    }

    public String alg() { return U.strOr(header.get("alg"), ""); }

    public String kid() { return U.strOr(header.get("kid"), ""); }

    /**
     * Checks the signature with key, which must fit the token's algorithm:
     * byte[] for HS*, an RSA key for RS and PS, an EC key for ES, an Ed25519
     * key for EdDSA. "none" is never accepted.
     */
    public void verify(Object key) throws Invalid {
        String alg = alg();
        byte[] data = signed.getBytes(StandardCharsets.US_ASCII);
        try {
            if (alg.equals("EdDSA")) {
                if (!(key instanceof PublicKey pk) || !pk.getAlgorithm().matches("Ed25519|EdDSA")) throw new Invalid("key does not match algorithm EdDSA");
                check(Signature.getInstance("Ed25519"), pk, data);
                return;
            }
            if (alg.length() != 5 || !alg.substring(2).matches("256|384|512")) throw new Invalid("unsupported algorithm \"" + alg + "\"");
            String bits = alg.substring(2);
            switch (alg.substring(0, 2)) {
                case "HS" -> {
                    if (!(key instanceof byte[] secret) || secret.length == 0) throw new Invalid("key does not match algorithm " + alg);
                    Mac mac = Mac.getInstance("HmacSHA" + bits);
                    mac.init(new SecretKeySpec(secret, "HmacSHA" + bits));
                    if (!MessageDigest.isEqual(mac.doFinal(data), sig)) throw new Invalid("invalid signature");
                }
                case "RS" -> {
                    if (!(key instanceof RSAPublicKey pk)) throw new Invalid("key does not match algorithm " + alg);
                    check(Signature.getInstance("SHA" + bits + "withRSA"), pk, data);
                }
                case "PS" -> {
                    if (!(key instanceof RSAPublicKey pk)) throw new Invalid("key does not match algorithm " + alg);
                    Signature s = Signature.getInstance("RSASSA-PSS");
                    s.setParameter(new PSSParameterSpec("SHA-" + bits, "MGF1", new MGF1ParameterSpec("SHA-" + bits), Integer.parseInt(bits) / 8, 1));
                    check(s, pk, data);
                }
                case "ES" -> {
                    if (!(key instanceof PublicKey pk) || !pk.getAlgorithm().equals("EC")) throw new Invalid("key does not match algorithm " + alg);
                    check(Signature.getInstance("SHA" + bits + "withECDSAinP1363Format"), pk, data);
                }
                default -> throw new Invalid("unsupported algorithm \"" + alg + "\"");
            }
        } catch (Invalid e) {
            throw e;
        } catch (Exception e) {
            throw new Invalid("invalid signature");
        }
    }

    private void check(Signature s, PublicKey pk, byte[] data) throws Exception {
        s.initVerify(pk);
        s.update(data);
        if (!s.verify(sig)) throw new Invalid("invalid signature");
    }

    public static Double numeric(Map<String, Object> claims, String name) { return U.num(claims.get(name)); }

    /** Enforces exp and nbf with the given leeway in seconds. */
    public static void validateTimes(Map<String, Object> claims, double leeway, boolean requireExp) throws Invalid {
        double now = System.currentTimeMillis() / 1000.0;
        Double exp = numeric(claims, "exp"), nbf = numeric(claims, "nbf");
        if (exp != null) {
            if (now > exp + leeway) throw new Invalid("token expired");
        } else if (requireExp) {
            throw new Invalid("token has no exp claim");
        }
        if (nbf != null && now < nbf - leeway) throw new Invalid("token not valid yet");
    }

    public static List<String> audiences(Map<String, Object> claims) {
        Object a = claims.get("aud");
        if (a instanceof String s) return List.of(s);
        return U.strings(a);
    }

    private static BigInteger big(Object v) { return new BigInteger(1, b64((String) v)); }

    /** Converts a JWK (public parts) into a public key. */
    public static PublicKey jwk(Map<String, Object> k) throws Exception {
        String kty = U.strOr(k.get("kty"), "");
        switch (kty) {
            case "RSA":
                return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(big(k.get("n")), big(k.get("e"))));
            case "EC": {
                String curve = switch (U.strOr(k.get("crv"), "")) {
                    case "P-256" -> "secp256r1";
                    case "P-384" -> "secp384r1";
                    case "P-521" -> "secp521r1";
                    default -> throw new IllegalArgumentException("unsupported curve");
                };
                AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
                ap.init(new ECGenParameterSpec(curve));
                return KeyFactory.getInstance("EC").generatePublic(
                    new ECPublicKeySpec(new ECPoint(big(k.get("x")), big(k.get("y"))), ap.getParameterSpec(ECParameterSpec.class)));
            }
            case "OKP": {
                if (!"Ed25519".equals(k.get("crv"))) throw new IllegalArgumentException("unsupported curve");
                byte[] x = b64((String) k.get("x"));
                byte[] spki = new byte[12 + x.length];
                System.arraycopy(new byte[] {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, 0, spki, 0, 12);
                System.arraycopy(x, 0, spki, 12, x.length);
                return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            }
            default:
                throw new IllegalArgumentException("unsupported key type \"" + kty + "\"");
        }
    }

    private static byte[] unsigned(BigInteger b) {
        byte[] a = b.toByteArray();
        return a.length > 1 && a[0] == 0 ? java.util.Arrays.copyOfRange(a, 1, a.length) : a;
    }

    public static Map<String, Object> rsaJwk(RSAPublicKey pub, String kid) {
        return U.obj("kty", "RSA", "kid", kid, "alg", "RS256", "use", "sig",
            "n", ENC.encodeToString(unsigned(pub.getModulus())), "e", ENC.encodeToString(unsigned(pub.getPublicExponent())));
    }

    /** Creates a token; key is byte[] for HS256 or an RSA PrivateKey for RS256. */
    public static String sign(String alg, String kid, Object key, Map<String, Object> claims) {
        Map<String, Object> hdr = new LinkedHashMap<>();
        hdr.put("alg", alg);
        hdr.put("typ", "JWT");
        if (kid != null && !kid.isEmpty()) hdr.put("kid", kid);
        String signed = ENC.encodeToString(Json.write(hdr).getBytes(StandardCharsets.UTF_8)) + "." + ENC.encodeToString(Json.write(claims).getBytes(StandardCharsets.UTF_8));
        try {
            byte[] sig;
            if (alg.equals("HS256")) {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec((byte[]) key, "HmacSHA256"));
                sig = mac.doFinal(signed.getBytes(StandardCharsets.US_ASCII));
            } else if (alg.equals("RS256")) {
                Signature s = Signature.getInstance("SHA256withRSA");
                s.initSign((PrivateKey) key);
                s.update(signed.getBytes(StandardCharsets.US_ASCII));
                sig = s.sign();
            } else {
                throw new IllegalArgumentException("unsupported signing algorithm " + alg);
            }
            return signed + "." + ENC.encodeToString(sig);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reads a claim as a list of strings; the claim may be a string, a space separated string or an array. */
    public static List<String> claimList(Map<String, Object> claims, List<String> path) {
        Object v = claimAt(claims, path);
        if (v instanceof String s) return s.isBlank() ? new ArrayList<>() : new ArrayList<>(List.of(s.trim().split("\\s+")));
        if (v instanceof List<?>) return U.strings(v);
        return null;
    }

    public static Object claimAt(Map<String, Object> claims, List<String> path) {
        if (path.isEmpty()) return null;
        Object cur = claims;
        for (String k : path) {
            Map<String, Object> m = U.map(cur);
            if (m == null) return null;
            cur = m.get(k);
        }
        return cur;
    }
}
