package kong4j.sso;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import kong4j.util.Hdr;
import kong4j.util.Json;
import kong4j.util.U;

/**
 * Seals values into tamper-proof, encrypted strings (AES-256-GCM) and keeps
 * them in cookies. Sessions live entirely in cookies, so any gateway node
 * holding the same secret can serve any request: nothing is stored server-side.
 */
public final class Codec {
    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final int CHUNK = 3800;
    private final SecretKeySpec key;

    public Codec(String secret) {
        key = new SecretKeySpec(U.sha256(("kong4j-session-v1:" + secret).getBytes(StandardCharsets.UTF_8)), "AES");
    }

    /** Encrypts v with an expiry. */
    public String seal(Map<String, Object> v, long ttlSeconds) {
        try {
            Map<String, Object> env = new LinkedHashMap<>();
            env.put("e", (double) (System.currentTimeMillis() / 1000 + ttlSeconds));
            env.put("d", v);
            byte[] plain = Json.write(env).getBytes(StandardCharsets.UTF_8);
            Deflater d = new Deflater(Deflater.BEST_SPEED, true);
            d.setInput(plain);
            d.finish();
            ByteArrayOutputStream z = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            while (!d.finished()) z.write(buf, 0, d.deflate(buf));
            d.end();
            byte[] nonce = new byte[12];
            U.RANDOM.nextBytes(nonce);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            byte[] ct = c.doFinal(z.toByteArray());
            byte[] out = new byte[12 + ct.length];
            System.arraycopy(nonce, 0, out, 0, 12);
            System.arraycopy(ct, 0, out, 12, ct.length);
            return ENC.encodeToString(out);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Decrypts a sealed value; null if it is missing, forged or expired. */
    public Map<String, Object> open(String s) {
        if (s == null || s.isEmpty()) return null;
        try {
            byte[] raw = Base64.getUrlDecoder().decode(s);
            if (raw.length < 28) return null;
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, raw, 0, 12));
            byte[] z = c.doFinal(raw, 12, raw.length - 12);
            Inflater inf = new Inflater(true);
            inf.setInput(z);
            ByteArrayOutputStream plain = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
                plain.write(buf, 0, n);
                if (plain.size() > (1 << 20)) return null;
            }
            inf.end();
            Map<String, Object> env = Json.parseObject(plain.toString(StandardCharsets.UTF_8));
            if (System.currentTimeMillis() / 1000.0 > U.dblOr(env.get("e"), 0)) return null;
            return U.map(env.get("d"));
        } catch (Exception e) {
            return null;
        }
    }

    public static String randomToken(int bytes) {
        byte[] b = new byte[bytes];
        U.RANDOM.nextBytes(b);
        return ENC.encodeToString(b);
    }

    public static String pkceChallenge(String verifier) { return ENC.encodeToString(U.sha256(verifier.getBytes(StandardCharsets.US_ASCII))); }

    // ---- cookies ----

    /** sameSite is "Lax", "None" or "" (attribute left out). */
    public record CookieOpts(String path, int maxAge, boolean secure, String sameSite) {
        public static CookieOpts of(boolean secure, int maxAge) { return new CookieOpts("/", maxAge, secure, "Lax"); }
        public CookieOpts withSameSite(String s) { return new CookieOpts(path, maxAge, secure, s); }
        public CookieOpts withPath(String p) { return new CookieOpts(p, maxAge, secure, sameSite); }
    }

    private static String cookie(String name, String value, CookieOpts o, int maxAge) {
        StringBuilder sb = new StringBuilder(name).append('=').append(value).append("; Path=").append(o.path());
        if (maxAge != 0) sb.append("; Max-Age=").append(Math.max(maxAge, 0));
        sb.append("; HttpOnly");
        if (o.secure()) sb.append("; Secure");
        String ss = o.sameSite();
        if ("None".equals(ss) && !o.secure()) ss = ""; // browsers reject SameSite=None without Secure
        if (ss != null && !ss.isEmpty()) sb.append("; SameSite=").append(ss);
        return sb.toString();
    }

    /** Writes value, split over several cookies when too large for one (IdP tokens easily exceed 4 KB). */
    public static void setCookie(Hdr h, String name, String value, CookieOpts o) {
        int i = 0;
        for (; !value.isEmpty() || i == 0; i++) {
            int n = Math.min(CHUNK, value.length());
            h.add("Set-Cookie", cookie(i == 0 ? name : name + "." + i, value.substring(0, n), o, o.maxAge()));
            value = value.substring(n);
        }
        // Terminate the chain so stale chunks from an older, longer value are ignored.
        h.add("Set-Cookie", cookie(name + "." + i, "", o, -1));
    }

    /** Reassembles a (possibly chunked) cookie; cookies maps a cookie name to its value. */
    public static String readCookie(Function<String, String> cookies, String name) {
        String first = cookies.apply(name);
        if (first == null) return null;
        StringBuilder sb = new StringBuilder(first);
        for (int i = 1; i < 16; i++) {
            String part = cookies.apply(name + "." + i);
            if (part == null || part.isEmpty()) break;
            sb.append(part);
        }
        return sb.toString();
    }

    public static void clearCookie(Hdr h, String name, CookieOpts o) {
        for (int i = 0; i < 4; i++) h.add("Set-Cookie", cookie(i == 0 ? name : name + "." + i, "", o, -1));
    }

    /** Parses Cookie request headers. */
    public static Map<String, String> parseCookies(List<String> lines) { return Hdr.cookies(lines); }
}
