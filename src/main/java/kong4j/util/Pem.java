package kong4j.util;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** PEM and DER helpers: the JDK has no public API for some of this. */
public final class Pem {
    private Pem() {}

    public record Pair(PrivateKey key, X509Certificate[] chain) {}

    private record Block(String type, byte[] der) {}

    private static List<Block> blocks(String pem) {
        List<Block> out = new ArrayList<>();
        int i = 0;
        while (true) {
            int b = pem.indexOf("-----BEGIN ", i);
            if (b < 0) break;
            int be = pem.indexOf("-----", b + 11);
            if (be < 0) break;
            String type = pem.substring(b + 11, be);
            int e = pem.indexOf("-----END " + type + "-----", be);
            if (e < 0) break;
            String body = pem.substring(be + 5, e).replaceAll("\\s", "");
            try {
                out.add(new Block(type, Base64.getDecoder().decode(body)));
            } catch (IllegalArgumentException bad) {
                throw new IllegalArgumentException("invalid base64 in PEM block " + type);
            }
            i = e + 1;
        }
        return out;
    }

    // ---- DER ----

    public static byte[] der(int tag, byte[]... parts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] p : parts) body.writeBytes(p);
        int n = body.size();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (n < 0x80) {
            out.write(n);
        } else {
            byte[] len = BigInteger.valueOf(n).toByteArray();
            int skip = len[0] == 0 ? 1 : 0;
            out.write(0x80 | (len.length - skip));
            out.write(len, skip, len.length - skip);
        }
        out.writeBytes(body.toByteArray());
        return out.toByteArray();
    }

    public static byte[] oid(String dotted) {
        String[] p = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(p[0]) * 40 + Integer.parseInt(p[1]));
        for (int i = 2; i < p.length; i++) {
            long v = Long.parseLong(p[i]);
            int n = 1;
            for (long x = v >> 7; x > 0; x >>= 7) n++;
            for (int k = n - 1; k >= 0; k--) out.write((int) (((v >> (7 * k)) & 0x7f) | (k > 0 ? 0x80 : 0)));
        }
        return der(0x06, out.toByteArray());
    }

    private static final byte[] NULL = {0x05, 0x00};
    private static final byte[] RSA = oid("1.2.840.113549.1.1.1");
    private static final byte[] EC = oid("1.2.840.10045.2.1");

    private static byte[] bitString(byte[] b) { return der(0x03, new byte[] {0}, b); }

    /** Finds the content of the first element with the given tag directly inside a SEQUENCE. */
    private static byte[] child(byte[] seq, int tag) {
        int[] pos = {0};
        readHeader(seq, pos); // outer sequence
        while (pos[0] < seq.length) {
            int t = seq[pos[0]] & 0xff;
            int len = readHeader(seq, pos);
            if (t == tag) return java.util.Arrays.copyOfRange(seq, pos[0], pos[0] + len);
            pos[0] += len;
        }
        return null;
    }

    private static int readHeader(byte[] b, int[] pos) {
        pos[0]++;
        int n = b[pos[0]++] & 0xff;
        if (n < 0x80) return n;
        int count = n & 0x7f, len = 0;
        for (int i = 0; i < count; i++) len = (len << 8) | (b[pos[0]++] & 0xff);
        return len;
    }

    // ---- keys and certificates ----

    public static List<X509Certificate> certificates(String pem) throws Exception {
        List<X509Certificate> out = new ArrayList<>();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        for (Block b : blocks(pem)) {
            if (b.type.equals("CERTIFICATE")) out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(b.der)));
        }
        if (out.isEmpty()) throw new IllegalArgumentException("no PEM encoded certificate found");
        return out;
    }

    public static PrivateKey privateKey(String pem) throws Exception {
        for (Block b : blocks(pem)) {
            switch (b.type) {
                case "PRIVATE KEY":
                    for (String alg : new String[] {"RSA", "EC", "Ed25519"}) {
                        try {
                            return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(b.der));
                        } catch (Exception next) {
                            // try the next algorithm
                        }
                    }
                    throw new IllegalArgumentException("unsupported private key algorithm");
                case "RSA PRIVATE KEY":
                    return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(
                        der(0x30, new byte[] {2, 1, 0}, der(0x30, RSA, NULL), der(0x04, b.der))));
                case "EC PRIVATE KEY": {
                    byte[] curve = child(b.der, 0xA0);
                    if (curve == null) {
                        byte[] priv = child(b.der, 0x04);
                        curve = oid(priv != null && priv.length > 48 ? "1.3.132.0.35" : priv != null && priv.length > 32 ? "1.3.132.0.34" : "1.2.840.10045.3.1.7");
                    }
                    return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(
                        der(0x30, new byte[] {2, 1, 0}, der(0x30, EC, curve), der(0x04, b.der))));
                }
                default:
            }
        }
        throw new IllegalArgumentException("no PEM encoded private key found");
    }

    /** Reads a public key from a PUBLIC KEY, RSA PUBLIC KEY or CERTIFICATE block. */
    public static PublicKey publicKey(String pem) throws Exception {
        for (Block b : blocks(pem)) {
            switch (b.type) {
                case "CERTIFICATE":
                    return certificates(pem).get(0).getPublicKey();
                case "RSA PUBLIC KEY":
                    return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der(0x30, der(0x30, RSA, NULL), bitString(b.der))));
                case "PUBLIC KEY":
                    for (String alg : new String[] {"RSA", "EC", "Ed25519"}) {
                        try {
                            return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(b.der));
                        } catch (Exception next) {
                            // try the next algorithm
                        }
                    }
                    throw new IllegalArgumentException("unsupported public key algorithm");
                default:
            }
        }
        throw new IllegalArgumentException("not PEM encoded");
    }

    public static String signatureAlgorithm(java.security.Key key) {
        return switch (key.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            default -> key.getAlgorithm();
        };
    }

    /** Parses a certificate chain and its key, and checks that they belong together. */
    public static Pair keyPair(String certPem, String keyPem) throws Exception {
        List<X509Certificate> chain = certificates(certPem);
        PrivateKey key = privateKey(keyPem);
        byte[] probe = "kong4j".getBytes(StandardCharsets.UTF_8);
        boolean ok;
        try {
            Signature s = Signature.getInstance(signatureAlgorithm(key));
            s.initSign(key);
            s.update(probe);
            byte[] sig = s.sign();
            Signature v = Signature.getInstance(signatureAlgorithm(key));
            v.initVerify(chain.get(0).getPublicKey());
            v.update(probe);
            ok = v.verify(sig);
        } catch (java.security.GeneralSecurityException e) {
            ok = false;
        }
        if (!ok) throw new IllegalArgumentException("private key does not match the certificate");
        return new Pair(key, chain.toArray(new X509Certificate[0]));
    }

    public static String encode(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der) + "\n-----END " + type + "-----\n";
    }

    private static byte[] time(Instant t) {
        boolean utc = t.atZone(ZoneOffset.UTC).getYear() < 2050;
        String s = DateTimeFormatter.ofPattern(utc ? "yyMMddHHmmss'Z'" : "yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(t);
        return der(utc ? 0x17 : 0x18, s.getBytes(StandardCharsets.US_ASCII));
    }

    /** Creates a self-signed certificate for the key pair (RSA or EC), valid for the given DNS names. */
    public static X509Certificate selfSigned(KeyPair kp, String cn, Instant notBefore, Instant notAfter, String... dnsNames) throws Exception {
        boolean rsa = kp.getPrivate().getAlgorithm().equals("RSA");
        byte[] alg = rsa ? der(0x30, oid("1.2.840.113549.1.1.11"), NULL) : der(0x30, oid("1.2.840.10045.4.3.2"));
        byte[] name = der(0x30, der(0x31, der(0x30, oid("2.5.4.3"), der(0x0C, cn.getBytes(StandardCharsets.UTF_8)))));
        byte[] serial = der(0x02, new BigInteger(120, U.RANDOM).add(BigInteger.ONE).toByteArray());
        List<byte[]> parts = new ArrayList<>(List.of(der(0xA0, new byte[] {2, 1, 2}), serial, alg, name, der(0x30, time(notBefore), time(notAfter)), name,
            kp.getPublic().getEncoded()));
        if (dnsNames.length > 0) {
            ByteArrayOutputStream san = new ByteArrayOutputStream();
            for (String d : dnsNames) san.writeBytes(der(0x82, d.getBytes(StandardCharsets.US_ASCII)));
            parts.add(der(0xA3, der(0x30, der(0x30, oid("2.5.29.17"), der(0x04, der(0x30, san.toByteArray()))))));
        }
        byte[] tbs = der(0x30, parts.toArray(new byte[0][]));
        Signature s = Signature.getInstance(signatureAlgorithm(kp.getPrivate()));
        s.initSign(kp.getPrivate());
        s.update(tbs);
        byte[] cert = der(0x30, tbs, alg, bitString(s.sign()));
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(cert));
    }
}
