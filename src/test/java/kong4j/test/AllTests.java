package kong4j.test;

import java.util.LinkedHashMap;
import java.util.Map;

/** Runs every test: java -cp ... kong4j.test.AllTests [name-filter]. Exits non-zero on failure. */
public final class AllTests {
    private AllTests() {}

    interface Test {
        void run() throws Exception;
    }

    public static void main(String[] args) {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        java.util.logging.Logger.getLogger("kong4j").setLevel(java.util.logging.Level.SEVERE);
        Map<String, Test> tests = new LinkedHashMap<>();
        tests.put("units", UnitTests::all);
        tests.put("admin crud", AdminTests::crud);
        tests.put("certificates and declarative config", AdminTests::certificatesAndDeclarative);
        tests.put("routing", ProxyTests::routing);
        tests.put("tls and sni", ProxyTests::tlsAndSni);
        tests.put("auth plugins", ProxyTests::authPlugins);
        tests.put("traffic plugins", ProxyTests::trafficPlugins);
        tests.put("load balancing", ProxyTests::loadBalancing);
        tests.put("oidc plugin tokens", SsoTests::oidcTokens);
        tests.put("oidc plugin login flow", SsoTests::oidcLogin);
        tests.put("saml plugin", SsoTests::samlPlugin);
        tests.put("saml attacks", SsoTests::samlAttacks);
        tests.put("admin tokens and roles", SsoTests::adminTokens);
        tests.put("admin password login", SsoTests::adminPassword);
        tests.put("admin oidc login", SsoTests::adminOidc);
        tests.put("admin saml login", SsoTests::adminSaml);
        tests.put("embedded store persists", StoreTests::embedded);
        tests.put("postgres cluster", StoreTests::postgres);
        tests.put("redis rate limit", StoreTests::redis);
        int failed = 0, ran = 0;
        for (Map.Entry<String, Test> t : tests.entrySet()) {
            if (args.length > 0 && !t.getKey().contains(args[0])) continue;
            long t0 = System.currentTimeMillis();
            ran++;
            try {
                t.getValue().run();
                System.out.printf("PASS  %s (%d ms)%n", t.getKey(), System.currentTimeMillis() - t0);
            } catch (StoreTests.Skipped s) {
                System.out.printf("SKIP  %s: %s%n", t.getKey(), s.getMessage());
            } catch (Throwable e) {
                failed++;
                System.out.printf("FAIL  %s: %s%n", t.getKey(), e);
                for (StackTraceElement el : e.getStackTrace()) {
                    if (el.getClassName().startsWith("kong4j")) System.out.println("        at " + el);
                }
            }
        }
        System.out.printf("%d tests, %d failed%n", ran, failed);
        System.exit(failed == 0 ? 0 : 1);
    }
}
