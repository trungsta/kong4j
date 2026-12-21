package kong4j.plugins;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/** Reads fields out of the form an identity provider posts to an assertion consumer URL. */
public final class SamlForm {
    private SamlForm() {}

    public static String field(byte[] body, String name) {
        for (String pair : new String(body, StandardCharsets.UTF_8).split("&")) {
            int i = pair.indexOf('=');
            try {
                if (i > 0 && URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8).equals(name)) return URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException malformed) {
                return null;
            }
        }
        return null;
    }
}
