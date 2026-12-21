# kong4j

A Java rewrite of kong: an API gateway that speaks the Kong
Gateway 3.x Admin API, with a built-in admin UI, OpenID Connect and SAML single
sign-on, and a datastore that is either embedded (one node) or PostgreSQL (many
nodes).

    clients ──► :8000 / :8443  proxy      routes → plugins → services → upstreams
    admins  ──► :8001          Admin API  Kong-compatible REST
            ──► :8002          admin UI   (Admin API under /api, sign-in under /auth)

It needs Java 21 or newer and nothing else: the HTTP server, HTTP client, TLS,
XML signatures and virtual threads all come from the JDK. The only libraries
are the PostgreSQL driver and SnakeYAML, both in `lib/`.

## Run it

A built jar is in `build/kong4j.jar`.

    bin\kong4j.cmd start            (Windows)
    bin/kong4j start                (Linux, macOS)

Then open http://127.0.0.1:8002, or use the API exactly as you would Kong's:

    curl -X POST http://127.0.0.1:8001/services -d name=orders -d url=http://orders.internal:8080
    curl -X POST http://127.0.0.1:8001/services/orders/routes -d "paths[]=/orders"
    curl -X POST http://127.0.0.1:8001/services/orders/plugins -d name=rate-limiting -d config.minute=100
    curl http://127.0.0.1:8000/orders

Build and test with only a JDK (no Maven, no network):

    build.cmd            build.cmd test          (Windows)
    sh build.sh          sh build.sh test        (Linux, macOS)

Other commands: `kong4j config db_import kong.yml`, `kong4j config db_export`,
`kong4j config parse kong.yml`, `kong4j version`.

## Configuration

The same settings as kongish, with Kong's names, from a file
(`kong4j start -c kong.conf`, see `kong.conf.example`) or `KONG_*` environment
variables.

| Setting | Default | Meaning |
|---|---|---|
| `database` | `embedded` | `embedded`, `postgres` or `off` (DB-less with `declarative_config`) |
| `prefix` | `kong4j-data` | where the embedded datastore lives |
| `pg_host`, `pg_port`, `pg_user`, `pg_password`, `pg_database`, `pg_ssl` | | PostgreSQL connection |
| `proxy_listen` | `0.0.0.0:8000, 0.0.0.0:8443 ssl` | |
| `admin_listen` | `127.0.0.1:8001` | |
| `admin_gui_listen` | `127.0.0.1:8002` | |
| `status_listen` | `off` | unauthenticated `/status` and `/metrics` |
| `trusted_ips`, `real_ip_header` | | load balancers whose `X-Forwarded-*` headers are trusted |
| `admin_token` | | static super-admin token (`Kong-Admin-Token` header) |
| `admin_gui_auth`, `admin_gui_auth_conf`, `admin_gui_url`, `password` | | admin sign-in, see below |

With neither `admin_token` nor `admin_gui_auth` set, the Admin API is open, as
in open-source Kong. It listens on 127.0.0.1 by default and kong4j logs a
warning if you expose it without authentication.

## Single sign-on

Identical to kongish in configuration and behaviour.

**Admin UI and Admin API.** `admin_gui_auth` is `basic-auth`, `openid-connect`
or `saml`:

    admin_gui_auth = openid-connect
    admin_gui_url  = https://gateway-admin.example.com
    admin_gui_auth_conf = {"issuer":"https://idp.example.com/realms/main","client_id":"kong4j","client_secret":"…","admin_claim":"email","authenticated_groups_claim":["groups"],"role_mapping":{"gateway-admins":"super-admin","auditors":"read-only"}}

    admin_gui_auth = saml
    admin_gui_auth_conf = {"issuer":"https://gateway-admin.example.com/auth/saml/metadata","idp_sso_url":"https://idp.example.com/sso","idp_certificate":"MIIC…","groups_attribute":"groups","admins":["alice@example.com"]}

Register `<admin_gui_url>/auth/oidc/callback` (OIDC) or
`<admin_gui_url>/auth/saml/acs` (SAML; metadata at `/auth/saml/metadata`) with
the identity provider. Access is opt-in: a user who signs in is refused unless
`admins` lists them, `role_mapping` maps one of their groups, or `default_role`
is set. Roles are `super-admin` and `read-only`. Automation uses the static
`admin_token` or tokens created under `/rbac/users`, which are stored hashed
and shown once. Sessions are AES-256-GCM sealed cookies; nothing is stored
server-side.

**Proxied traffic.** The `openid-connect` plugin validates bearer JWTs against
the provider's JWKS, introspects opaque tokens, exchanges Basic credentials,
and runs the browser login (authorization code + PKCE) with a session cookie.
The `saml` plugin signs visitors in through a SAML 2.0 IdP;
`assertion_consumer_path` is relative to the route.

## How it differs from kongish

| | kongish (Go) | kong4j (Java) |
|---|---|---|
| Inbound protocols | HTTP/1.1, HTTP/2, WebSocket | HTTP/1.1 only (the JDK server has no HTTP/2 or WebSocket upgrade) |
| Throughput, same 4-vCPU VM, load generator and upstream on the same machine | about 27,000 requests/s | about 12,000 requests/s |
| SAML | crewjam/saml; encrypted assertions supported | JDK XML signatures; encrypted assertions are refused |
| Route regexes | RE2 | `java.util.regex` (closer to Kong's PCRE, but a badly written pattern can backtrack heavily) |
| PostgreSQL tables | `kongish_entities`, `kongish_meta` | `kong4j_entities`, `kong4j_meta` (the two do not share a database schema) |
| Response header names | canonical (`X-Kong-Request-Id`) | as the JDK server writes them (`X-kong-request-id`); HTTP header names are case-insensitive |
| `/status` connection counters | real | requests in flight; accepted and handled mirror the request count |

Everything else is a straight port: the same entities, endpoints, error
bodies, 18 plugins, router ordering, load balancing and health checks, the same
admin UI, and the same list of things that are not implemented (stream
proxying, the expressions router, Lua and other Kong plugins, workspaces beyond
`default`, consumer groups, hybrid mode, `rate-limiting` with `policy: cluster`,
`key_in_body`, request body rewriting, vault resolution). See kongish's README
for that list in full.

On throughput: the JDK's built-in server and client are convenient but not
fast. If this matters more than having no dependencies, put the proxy on Netty
or Jetty; the plugin, router and balancer code does not depend on the server.
Nodes are stateless either way, so you can also scale out behind a load
balancer with `database = postgres`.

## How this was checked

`sh build.sh test` runs 19 tests against the real Admin API and proxy over
HTTP: entity CRUD and Kong's error bodies, declarative import and export,
routing, TLS by SNI, every auth and traffic plugin, load balancing with a dead
target, complete OIDC and SAML sign-ins for both the plugins and the admin UI
against in-process identity providers, a two-node PostgreSQL cluster (when
`KONG4J_TEST_PG` is set), and a stand-in Redis. Because the SAML code here is
hand-written on top of the JDK's XML signature support rather than a library,
it has its own test for forged responses: unsigned, signed with another key,
altered after signing, signature wrapping, wrong audience, recipient or
destination, expired, replayed, unsolicited, and DOCTYPE payloads are all
refused, with a control showing the unaltered response is accepted.
The admin UI was exercised in a browser against the Java backend.

Not exercised: real identity providers (Okta, Entra ID, Keycloak), a real
Redis, decK, active health checks, the least-connections and latency balancers,
the three logging plugins, `build.cmd` and `bin\kong4j.cmd` (written but only
the `sh` versions were run), and `pom.xml` (Maven Central was unreachable, so
the project was built with plain `javac`; treat the pom as a starting point).
The Admin API was written from Kong's documented behaviour and has not been
diffed against a running Kong.

A hand-written SAML service provider deserves a second pair of eyes before it
guards anything important, however many tests it passes.

## Notes on the libraries in lib/

* `postgresql-42.7.15.jar` is the official release from the pgjdbc GitHub releases page.
* `snakeyaml-2.8-SNAPSHOT.jar` was compiled from the `master` branch of
  github.com/snakeyaml/snakeyaml, because released jars are only published to
  Maven Central. Swap in a released `snakeyaml-2.x.jar` when you can (and
  update the `Class-Path` line in `build.sh` / `build.cmd`).

## Layout

    src/main/java/kong4j/Main.java, Config.java   entry point, CLI, settings
    …/store     in-memory configuration with embedded-file and PostgreSQL backends
    …/schema    Kong entity definitions and validation
    …/dao       uniqueness, foreign keys, cascades, pagination, Kong error bodies
    …/admin     Admin API, admin sign-in and tokens, declarative config, UI hosting
    …/proxy     router, load balancer, health checks, reverse proxy, SNI
    …/plugin    plugin contract;  …/plugins  the bundled plugins
    …/sso       JWT/JWKS, OIDC relying party, SAML service provider, sealed cookies
    …/util      JSON, PEM/DER, headers, HTTP server helpers
    src/main/resources/kong4j/ui                  the admin UI (plain HTML, CSS, JavaScript)
    src/test/java/kong4j/test                     end-to-end tests and a throughput benchmark
