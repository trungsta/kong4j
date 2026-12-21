# Example: kong4j handling OAuth for two Spring Boot 4 applications

    browser / API client ──► gateway :8000 ──► /orders ──► orders-service:8080
                                │          └─► /users  ──► users-service:8080
                                └── signs callers in with ──► Keycloak :8180

The gateway authenticates every request with its `openid-connect` plugin
(OAuth 2.0 / OpenID Connect). The applications contain no OAuth code: they only
read the `X-User-Name` header the gateway adds.

Run it (needs only Docker):

    docker compose up --build

Keycloak takes about half a minute to start.

## Try it

**In a browser.** Open http://localhost:8000/orders and sign in as `alice` /
`alice`. http://localhost:8000/users then opens without a second sign-in, and
http://localhost:8000/users/logout signs out.

**As an API client with a bearer token.** Get a token from Keycloak and send it:

    TOKEN=$(curl -s -u batch-job:batch-job-demo-secret -d grant_type=client_credentials \
      http://localhost:8180/realms/demo/protocol/openid-connect/token | sed 's/.*"access_token":"\([^"]*\)".*/\1/')
    curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/users

**As an API client with client credentials.** The gateway fetches the token itself:

    curl -u batch-job:batch-job-demo-secret http://localhost:8000/orders

Without credentials a `GET` is redirected to the sign-in page and anything else
gets `401`.

## What is here

| File | What it is |
|---|---|
| `docker-compose.yml` | the gateway (built from the repository root), Keycloak and the two applications |
| `kong.yml` | the gateway's configuration: a service and a route per application, the global `openid-connect` plugin, and a 30 requests/minute rate limit on `/orders` |
| `keycloak/demo-realm.json` | the `demo` realm imported at start: the `kong4j` client (browser sign-in), the `batch-job` client (client credentials) and the user `alice` |
| `orders-service/`, `users-service/` | two independent Spring Boot 4 (Web MVC, Java 21) applications |

| Address | |
|---|---|
| http://localhost:8000 | the gateway's proxy |
| http://localhost:8002, http://localhost:8001 | the gateway's admin UI and Admin API |
| http://localhost:8180 | Keycloak (admin console: `admin` / `admin`) |

The gateway runs DB-less (`KONG_DATABASE=off`), so `kong.yml` is the whole
configuration and is reloaded from the file on every start. Only the gateway
and Keycloak publish ports; the applications can be reached through the gateway alone.

Every password and client secret here is a demo value kept in plain files.
Replace them, and serve everything over HTTPS, before using this as a starting point.
