# KBFF - Ktor Backend-for-Frontend Library

[![Build and Test](https://github.com/kevinrjones/kbff/actions/workflows/build.yml/badge.svg)](https://github.com/kevinrjones/kbff/actions/workflows/build.yml)
![Kotlin](https://img.shields.io/badge/kotlin-2.3.21-blue.svg?logo=kotlin)
![Ktor](https://img.shields.io/badge/ktor-3.6.3-blue.svg?logo=ktor)
![JDK](https://img.shields.io/badge/JDK-21-blue.svg)

KBFF is a Ktor library designed to simplify the implementation of the **Backend-for-Frontend (BFF)** pattern using OpenID Connect (OIDC). It manages the complexities of authentication, secure session storage, and request proxying, allowing you to build secure modern web applications.

For a complete setup and integration walkthrough, see the [KBFF user guide](docs/KBFF-USER-DOCS.md), including Ktor, Angular, and React examples.

## Key Features

- **OIDC Integration**: Support for Authorization Code Flow with PKCE (Proof Key for Code Exchange).
- **Secure Session Management**: Server-side sessions using secure, `HttpOnly`, `SameSite` cookies to mitigate XSS and CSRF.
- **Reverse Proxy**: Built-in reverse proxy that automatically injects OIDC Access Tokens into requests forwarded to downstream APIs.
- **Token Lifecycle**: Automatic handling of token expiration and silent refresh using Refresh Tokens.
- **Security Hardening**: Standard security headers (CSP, HSTS, X-Frame-Options, etc.) and CSRF protection for state-changing requests.
- **BFF Endpoints**: Pre-configured routes for `login`, `callback`, `logout`, and retrieving authenticated `user` information.

## Prerequisites

The build imports the Ktor BOM to align transitive Ktor modules with the version in `gradle/libs.versions.toml`. Scan the consuming application's resolved dependency graph separately before deployment.

The Gradle wrapper pins version 9.9.4 and its distribution SHA-256. Gradle locks resolved dependencies in `gradle.lockfile` and verifies SHA-256 checksums in `gradle/verification-metadata.xml`. CI runs with strict dependency verification. Review lock and checksum changes against trusted upstream sources before accepting dependency updates.

- **Java 21** or higher.
- **Ktor 3.x** or higher.
- A compatible OpenID Connect (OIDC) Identity Provider (e.g., Keycloak, Auth0, Entra ID).

## Installation

Add the current released version from Maven Central to your `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.knowledgespike:kbff:<kbff-version>")
}
```

Replace `<kbff-version>` with a released version listed on [Maven Central](https://central.sonatype.com/artifact/com.knowledgespike/kbff). Do not assume the latest source change is already published.

## Configuration

Configure the library using the `KbffConfiguration` DSL:

The example below is for local development. Do not set `isProduction = false` in a deployed application. Production OIDC and proxy endpoints must use HTTPS.

```kotlin
val kbffConfig = KbffConfiguration().apply {
    environment(isProduction = false) // Local development only
    oidc {
        authority = "https://your-idp.com/realms/your-realm"
        clientId = "your-client-id"
        clientSecret = "your-client-secret"
        scopes = listOf("openid", "profile", "email", "offline_access")
        redirectUri = "http://localhost:8080/signin-oidc"
        postLogoutRedirectUri = "http://localhost:8080/"
    }
    proxy {
        // Map local path to downstream service
        endpoint(
            "/api",
            "https://downstream-service.com/api/v1"
        )
    }
    security {
        enableCsrf = true
        csp = "default-src 'self';"
    }
}
```

## Usage

Integrating KBFF into your Ktor application:

```kotlin
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffSession

fun Application.module() {
    // 1. Dependency Injection (Example using Koin)
    install(Koin) {
        modules(module {
            single { kbffConfig }
            single { HttpClient(CIO) { install(ContentNegotiation) { json() } } }
            single { OidcService(get(), get()) }
        })
    }

    val oidcService by inject<OidcService>()
    val httpClient by inject<HttpClient>()
    val kbffSessionStorage = InMemoryKbffSessionStorage()
    val sessionCookieName = if (kbffConfig.isProduction) "__Host-BFF_SESSION" else "BFF_SESSION"

    // 2. Setup Sessions (Required)
    install(Sessions) {
        cookie<KbffSession>(sessionCookieName, kbffSessionStorage) {
            cookie.path = "/"
            cookie.httpOnly = true
            cookie.secure = kbffConfig.isProduction
            cookie.maxAgeInSeconds = 0 // Session-scoped cookie (production requires 0 or <= 28800s)
            cookie.extensions["SameSite"] = "Lax"
        }
    }

    // 3. Apply Security Headers and CSRF protection
    installKbffSecurityHeaders(kbffConfig)
    installKbffCsrfProtection(kbffConfig)

    // 4. Configure Authentication Provider
    install(Authentication) {
        kbffOidc("kbff-auth", kbffConfig)
    }

    // 5. Register BFF and Proxy Routes
    routing {
        kbffAuthRoutes(oidcService, kbffConfig, sessionStorage = kbffSessionStorage)
        kbffProxyRoutes(kbffConfig, httpClient, oidcService)
        
        // Protect local routes with the BFF authentication
        authenticate("kbff-auth") {
            get("/protected") {
                call.respondText("This is a protected local route")
            }
        }
    }
}
```

`KbffAuthRoutes` and `kbffOidc` require server-side session storage. Do not configure `cookie<KbffSession>` without a storage argument. A value-based cookie stores the session payload in the browser. That payload can include tokens and claims. The built-in login route and authentication provider reject value-based sessions.

In production, use the `__Host-BFF_SESSION` cookie name with `Secure`, `Path=/`, and no `Domain` attribute. The `__Host-` prefix prevents sibling subdomains from setting a parent-domain session cookie. Set `maxAgeInSeconds` to `null` or `0` for a session cookie, or use a value no greater than the eight-hour session timeout. Do not rely on Ktor's longer default lifetime. When migrating from `BFF_SESSION`, expire the old cookie using its original path and domain attributes; do not keep accepting it alongside the prefixed cookie.

`InMemoryKbffSessionStorage` can be used in production only for a deployment with exactly one application process and an explicit `allowSingleInstanceProduction = true` argument to `kbffAuthRoutes`. The session store must keep revocation tracking enabled. Production must also pass `loginTransactionStorage` and `loginClientKeyResolver` explicitly. Pass the same session storage instance to the session cookie and `kbffAuthRoutes`. This option does not support multiple instances or overlapping deployments. A restart loses sessions and pending logins, so users must sign in again. For multiple instances, use durable shared storage and a host-supplied shared login coordinator.

```kotlin
import io.ktor.server.plugins.origin

val loginTransactionStorage = InMemoryKbffSessionStorage(
    maxSessions = 1_000,
    idleTimeoutMillis = 5 * 60 * 1_000L,
    absoluteTimeoutMillis = 5 * 60 * 1_000L,
    trackRevokedSessionIds = false
)

kbffAuthRoutes(
    oidcService = oidcService,
    configuration = kbffConfig,
    sessionStorage = kbffSessionStorage,
    loginTransactionStorage = loginTransactionStorage,
    loginClientKeyResolver = { call -> call.request.origin.remoteHost },
    allowSingleInstanceProduction = true
)
```

The resolver above uses the connection's remote address. Behind a reverse proxy, configure trusted forwarded headers and use a resolver that reads the verified client address. Do not trust arbitrary `X-Forwarded-For` values.

This opt-in does not disable other production checks. Keep HTTPS endpoints and the production `__Host-` secure session cookie. Deploy only one process at a time; stop the old process before starting its replacement.

Login state, nonce, and PKCE verifier are stored separately from the user's session. The login flow uses an opaque, HTTP-only `KBFF_LOGIN_BINDING` cookie and an HTTP-only browser-generation cookie (the production names have the `__Host-` prefix). Shared deployments must use `loginTransactionStorage` with atomic read-and-delete behavior across application instances. Stores without atomic consumption reject login callbacks. The process-local defaults allow 1,000 pending transactions, 50 pending transactions per client key, and a five-minute lifetime. The per-client rate limit is 10 starts per minute. At total capacity, the local coordinator replaces an older entry from a more heavily loaded client, and the stored transaction is invalidated. For the process-local implementation, capacity and lifetime can be set with `maxLoginTransactions`, `maxLoginTransactionsPerClient`, and `loginTransactionTtlMillis`. A host-supplied distributed coordinator and transaction store must enforce suitable shared capacity limits. These limits do not replace ingress rate limits. IPv6 client keys share a `/64` bucket.

The in-memory store holds up to 2,000 sessions, with a 32 KiB limit for each serialized session. It removes idle sessions after 30 minutes and all sessions after 8 hours. When it reaches capacity, it rejects new sessions until expired records are removed. Revocation tombstones are pruned only after the longer of `revocationRetentionMillis` and the absolute session lifetime. Before then, the store rejects reuse of a revoked session ID. When the bounded tombstone capacity is reached, new session writes and additional revocations fail closed.

KBFF expires an authenticated session after 30 minutes without activity or 8 hours from login. It rejects missing or expired access-token expiry values. The proxy refreshes a token when it expires within 10 seconds; if refresh fails, the local session is cleared and the request is not sent upstream. Logout and refresh failure invalidate the local KBFF session, but do not call an OIDC provider's token-revocation endpoint. An already-issued access token may remain usable at an upstream until it expires or the provider revokes it.

## Built-in Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/bff/login` | `GET` | Initiates the OIDC login flow. Accepts `returnUrl` parameter. |
| `/signin-oidc` | `GET` | OIDC callback handler (configured via `redirectUri`). |
| `/bff/logout` | `POST` | Logs out locally and, if configured, at the IDP. Requires the CSRF header. Returns a redirect by default or JSON when `Accept: application/json` is sent. |
| `/bff/user` | `GET` | Returns the current user's claims as JSON. |


### CSRF Protection
`kbffAuthRoutes` installs the application-level CSRF guard for unsafe requests that carry a `KbffSession`. If you use the authentication provider without those routes, install `installKbffCsrfProtection(kbffConfig)` after `Sessions`. Explicit installation is also safe with `kbffAuthRoutes`; conflicting security settings are rejected. Set `security = kbffConfig.security` on `kbffOidc` so the provider uses the same policy. The guard does not protect sessions from other authentication systems. Hosts must protect those routes separately. Do not rely on provider ordering when multiple authentication providers are enabled.

When CSRF protection is enabled, unsafe requests covered by the guard, the KBFF authentication provider, the proxy, or logout must include the session's CSRF header. By default, this header is `X-CSRF`. `GET`, `HEAD`, and `OPTIONS` are exempt and must not change state.
Send the current `csrfToken` from `/bff/user` in the configured header when calling `POST /bff/logout`. Do not put this token in a URL. GET logout is not supported.

The proxy also checks Fetch Metadata by default. It returns `403` when `Sec-Fetch-Site` is `cross-site` or `Sec-Fetch-Mode` is `navigate`, including for proxied `GET` and `HEAD` requests. Same-origin fetch requests pass this check. Requests without these headers keep the configured CSRF behavior. Set `security.enableProxyFetchMetadataProtection = false` only when the host has another control for this risk.

For a browser app that must control navigation after the POST, request JSON and navigate to the returned URL:

```javascript
const userResponse = await fetch('/bff/user');
if (!userResponse.ok) throw new Error('Could not load the current session');
const { csrfToken } = await userResponse.json();

const logoutResponse = await fetch('/bff/logout', {
  method: 'POST',
  headers: {
    'X-CSRF': csrfToken,
    'Accept': 'application/json'
  }
});
if (!logoutResponse.ok) throw new Error('Logout could not be completed');

const { redirectUrl } = await logoutResponse.json();
window.location.assign(redirectUrl);
```

Replace `X-CSRF` if you configured another header name. The JSON response has a `redirectUrl` field. If the provider has no logout endpoint, this field is `/` and only the local session is cleared. By default, `includeIdTokenHintInLogout` is `false` so logout URLs send `client_id` and `post_logout_redirect_uri` instead of exposing raw ID tokens to browser JavaScript or URL logs; opt in to `includeIdTokenHintInLogout = true` only if your provider strictly requires `id_token_hint`. All auth endpoints emit `Cache-Control: no-store`. If provider logout setup fails, KBFF still clears the local session and returns an error; a CSRF failure does not clear the session.

Register the exact `postLogoutRedirectUri` with the identity provider. If that provider requires an ID-token hint, enable it in the OIDC configuration:

```kotlin
oidc {
    postLogoutRedirectUri = "https://stats.example.com/"
    includeIdTokenHintInLogout = true
}
```

The provider can still show a confirmation page or choose another final page. The ID-token hint is sent in the provider logout URL's query string. Keep this option off unless required, and do not log or collect the full logout URL. See [Logout behavior in the user guide](docs/KBFF-USER-DOCS.md#10-logout-behavior) for setup steps and troubleshooting.

Proxy endpoints allow `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, and `OPTIONS` by default, but safe methods also need to be listed in `safeMethods` (which defaults to `GET` and `HEAD`). `TRACE`, `CONNECT`, and unlisted methods are rejected. Set `allowedMethods` on an endpoint to restrict the methods it can forward; set `safeMethods = emptySet()` to disable safe methods. Safe methods do not require the CSRF header. Confirm that each downstream `GET`, `HEAD`, and `OPTIONS` operation is read-only before exposing it through the BFF.

The proxy checks the HTTP method. It does not check the user's role or permission for each downstream resource. The downstream service must enforce resource authorization.

Proxy request bodies are limited to 1 MiB by default with `proxy { maxRequestBytes = ... }`. Oversized fixed-length and streamed bodies are rejected with `413`; accepted bodies are buffered before forwarding. Budget for at least two full body copies per concurrent upload, plus buffer growth and other heap use. At the defaults, two copies alone can use about 200 MiB. Set both limits from the host's heap budget and load-test them.

Refresh result coordination is local to one route installation. A shared session store or session affinity alone does not provide atomic refresh and conditional session writes across instances or rebalancing. The library does not supply a distributed refresh coordinator. Do not rely on it for rotating refresh tokens in a multi-instance deployment until the host provides and verifies shared atomic refresh, revocation, and stale-write protection for all session mutations.

`KbffRefreshSessionStorage` defines refresh-claim and conditional-update primitives used by both `kbffProxyRoutes` and `POST /bff/logout` when the Ktor session provider and `kbffAuthRoutes(sessionStorage = ...)` share the same storage instance. A storage mismatch, stale claim, or revocation error fails closed. The in-memory implementation supports the explicit single-instance production option described above, as well as development and tests. Revocation tombstones remain until process exit; when their configured capacity is full, new session writes and new revocations fail closed. Multi-instance production deployments require a durable, shared `KbffRefreshSessionStorage` implementation.

### OIDC Token Validation
The first login succeeds only when the token response contains a valid ID token. KBFF checks the token signature, expiry, issuer against the configured `authority`, audience, authorized party, not-before time, and the nonce stored for that login. By default, only the configured client ID is trusted in `aud`; add exact values to `oidc.trustedIdTokenAudiences` only when the provider intentionally issues multi-audience ID tokens. Multi-audience tokens must set `azp` to this client. A future `nbf` is allowed up to 60 seconds for clock skew. A missing or invalid ID token, or a missing login nonce, stops the login. KBFF does not store tokens from that failed response in the session.

OIDC discovery and every configured provider endpoint must use HTTPS and the same origin as `authority`, unless the origin is listed in `allowedEndpointOrigins`. HTTPS OIDC endpoints with IP-literal hosts are rejected. In non-production mode, explicitly allowed loopback HTTP origins are accepted for local testing. KBFF does not follow redirects for discovery, token, UserInfo, or JWKS requests. OIDC responses and JWKS responses are limited to 1 MiB. The default total request deadline is 10 seconds; connection and inactivity timeouts are 5 seconds.

ID-token validation runs on a bounded worker pool and reuses a JWKS cache for up to five minutes. New key IDs and signature failures can trigger a rate-limited refresh, including when a provider rotates key material under the same key ID. Concurrent or rate-limited rotation attempts can temporarily fail. A removed key may remain accepted until refresh or cache expiry. Cancellation stops waiting promptly, but an underlying blocking connection can take longer to close.

Each `OidcService` takes a configuration snapshot when it is created. Changes to the original configuration do not update that service. To change providers or credentials, create and validate a new service and replace it in the host application; coordinate in-flight requests during the replacement.

When a session has UserInfo claims, token refresh replaces them with current claims from the provider. Refresh fails if the UserInfo endpoint is unavailable or returns another subject. Applications that authorize local routes from UserInfo roles should test this behavior with their provider.

Every `getUserInfoClaims` call must include the nonblank subject from the validated ID token. Calls without it fail before contacting the provider.

`sslCertificatePath` adds trust anchors to the separate JWKS HTTPS connection using an `X509ExtendedTrustManager` that enforces certificate-chain and SAN/hostname verification across JSSE `SSLSocket` and `SSLEngine` connections. The path does not automatically configure the Ktor `HttpClient` engine supplied by the host; use `kbffConfig.createOidcTrustManager()` on a dedicated JSSE-backed OIDC `HttpClient` for discovery, token, PAR, and UserInfo, and pass a separate `HttpClient` instance to `kbffProxyRoutes` so private OIDC CA anchors are not trusted for upstream proxy traffic. KBFF rejects HTTPS OIDC URLs that use IP literals, but it cannot inspect whether an arbitrary injected engine disables DNS-name verification. The host must use and verify a hostname-checking OIDC engine. `sslTrustAll` is deprecated and always fails configuration validation.

Login transaction and browser-generation state must use a shared, linearizable coordinator for multi-instance production. `kbffAuthRoutes` fails at startup if the injected `loginCoordinator` does not report `supportsDistributedCoordination = true`, unless `allowSingleInstanceProduction = true` is explicitly set with the built-in in-memory coordinator and in-memory stores. The library does not provide a distributed implementation. The host adapter for a shared deployment must coordinate registration, commit, and revocation across instances and restarts. Use shared atomic `loginTransactionStorage` when callbacks can move between instances; otherwise a callback on an instance without its transaction fails closed. The process-local coordinator is not safe for multiple application processes.

Pending logins that carry an existing session are linked to that session, so logout can revoke them before the browser receives a new generation cookie. Parent-session tracking is bounded; if revocation state reaches capacity, logout fails with `503` rather than silently losing protection. Each browser may keep up to 10 pending login bindings; expired bindings release capacity after the five-minute transaction lifetime even when browser revocation state remains.

A route-level regression holds a callback response for 31 seconds while logout is in flight, then checks that its session cookie is rejected. The test uses an in-memory transport; network intermediaries and multi-instance deployments need separate verification.

The built-in login transaction store holds up to 1,000 transactions for up to five minutes. It returns `503` when full. Each route installation also allows 10 login starts per remote address in a fixed 60-second window (configurable via `maxLoginStartsPerWindow` on `kbffAuthRoutes`) and tracks at most 10,000 bounded client keys (`maxLoginClients`); excess starts return `429`. Behind a reverse proxy, `request.origin.remoteHost` represents the proxy address unless Ktor's `ForwardedHeaders` or `XForwardedHeaders` plugin is installed. Install forwarded-header plugins only when your ingress proxy strips untrusted client forwarding headers, and configure `useLastProxy()` or `skipKnownProxies(...)` rather than Ktor's default leftmost `X-Forwarded-For` selection so clients cannot spoof addresses to exhaust the rate-limit table. The limit is process-local and does not replace a trusted ingress rate limit. Monitor capacity and rate-limit errors.

Add only exact origins to `allowedEndpointOrigins`, for example `https://keys.example.net` or `https://login.example.net:8443`. Do not add a path or a wildcard. Keep this list as short as possible.

The default client authentication method is `CLIENT_SECRET_BASIC`. Set `clientAuthenticationMethod` to `CLIENT_SECRET_POST` if the provider requires a form secret. Set it to `NONE` only for a public client with no client secret. KBFF does not change the configured method after an authentication error.

For an existing session, a refresh response must contain a replacement ID token. KBFF validates it and requires the same issuer, subject, and audience set as the existing session. A missing ID token makes refresh fail and requires reauthentication; KBFF does not reuse possibly stale identity or authorization claims. The current refresh token is retained when the provider does not return a replacement. UserInfo claims are accepted only when their `sub` matches the validated ID token.

For session refresh, `refreshTokens` rejects a token that does not match the stored session token and requires identity claims for the configured issuer and client. These claims must come from the earlier validated login and trusted server-side session storage. Calling `refreshTokens` without a session is a separate token operation; its result must not be attached to a session without identity validation.

When a refreshed ID token omits `auth_time`, KBFF retains the original session value. It rejects a changed value or a new value when the original session had none. Hosts that require recent authentication must reject a missing `auth_time` and apply their own freshness policy.

### Authenticated Response Caching
Successful `/bff/user` and proxy responses include `Cache-Control: no-store`. The proxy does not forward upstream cache directives. Configure shared caches to respect this policy; deployment-specific cache behavior still requires verification.

### Browser-Visible Claims and Diagnostics
`/bff/user` returns only claims listed in `security.exposedClaims`. The default list contains common profile and role claims. Provider claims that start with `bff:` are reserved and are not returned. KBFF returns fixed public authentication errors and does not log token values, callback state, or query strings.

Session and principal string representations omit credentials, identifiers, and claim values. Do not log individual `KbffClaim` objects; they can contain sensitive data.

### Active Upstream Content
The proxy allows inline responses for JSON, problem JSON, plain text, PNG, JPEG, GIF, and WebP. It serves other, missing, or ambiguous content types as `application/octet-stream` attachments with a sandbox content security policy and `X-Content-Type-Options: nosniff`. It returns `502` instead of the upstream body if existing host headers conflict with this policy. A local headless Chrome 159 test covered HTML, SVG, XML, XSL, and multipart responses. Verify these headers and browser behavior in the host deployment and other supported browsers. Use a separate origin for untrusted content when possible.

### Proxy Headers and Redirects
The proxy forwards only these end-to-end request headers: `Accept`, `Accept-Language`, `Cache-Control`, `Content-Language`, `If-Match`, `If-Modified-Since`, `If-None-Match`, `If-Range`, `If-Unmodified-Since`, `Range`, and `User-Agent`, plus a single validated `Content-Type` header on body-bearing requests (duplicate or malformed `Content-Type` headers are rejected with `400`, and `Content-Encoding` is stripped). It replaces any caller `Accept-Encoding` with `identity` and rejects encoded upstream responses with `502`. It removes browser cookies, caller `Authorization`, CSRF, forwarding, identity, hop-by-hop, and `Connection`-nominated headers. It then sets one `Authorization: Bearer` header from the server-side session. Upstream `WWW-Authenticate`, `Expires`, and duplicate `Location` headers are not forwarded. The client frames the body and generates a valid `Content-Length` when it is known; it does not copy framing headers verbatim.

The proxy uses a separate client over the supplied client's HTTP engine. It does not use that client's plugins or default request headers. This prevents a client cookie jar, authentication plugin, or default credential from adding headers to a proxied request. Engine settings, such as TLS trust, still apply. The proxy applies its own overall request timeout; configure engine-level connection and TLS timeouts as well. The proxy does not follow upstream redirects. Configure each proxy endpoint to the final upstream URL and do not rely on client-level redirect or authentication plugins. A custom engine must not add credentials or follow redirects itself. The application owns the supplied client and must close it with the application lifecycle.

For `GET`, `HEAD`, and `OPTIONS`, the proxy forwards a `Location` only when it resolves within the configured upstream base path and rewrites it to the matching proxy path. It rejects dot segments and percent-encoded paths in redirect locations. An upstream redirect after any other method returns `502` instead of redirecting the browser.

The proxy rejects a caller query key that matches a configured target query key after decoding. Key comparison is case-sensitive. Repeated non-colliding caller keys are forwarded. Do not use target query parameters as an authorization boundary: upstream services must enforce tenant and resource access, including any query-key normalization they apply.

### Proxy Resource Limits
The proxy allows at most 100 requests at a time globally, 10 per session by default, and 20 per principal by default (`maxConcurrentRequestsPerPrincipal`). These permits are acquired before token refresh and downstream work. It returns `429` when a session or principal exceeds its concurrency quota and `503` when global slots are in use. Limits are local to one route installation, not shared across instances. Each request has a 30-second time limit. The proxy streams unencoded response bodies in small chunks and allows up to 25 MiB per response. It requests `Accept-Encoding: identity` and returns `502 Bad Gateway` if an upstream sends a content encoding anyway. If a response without a declared size exceeds the limit after streaming starts, KBFF stops the transfer; the client may see a truncated response. Set `maxConcurrentRequests`, `maxConcurrentRequestsPerSession`, `maxConcurrentRequestsPerPrincipal`, `requestTimeoutMillis`, and `maxResponseBytes` in the `proxy` configuration when you need different limits.

### Proxy Path Boundaries
The proxy adds only path segments captured by its route to the configured upstream path. Query values do not change the path. A query parameter named `proxy`, including repeated values, stays in the query string.

The proxy rejects dot segments, embedded slash or backslash characters, control characters, and path segments that still contain `%` after route decoding. This blocks ambiguous and double-encoded path syntax. The proxy encodes each accepted segment separately. Use normal path segments. Safe encoded characters, such as a space, are encoded again before the request is sent upstream.

### Production Proxy TLS
Production proxy targets must use HTTPS. TLS between the browser and an ingress proxy does not secure a later connection from the application to a downstream API. Configure an HTTPS target that the application's proxy HTTP client can resolve and validate, and route that hostname to the intended API. Do not use a Docker-internal `http://service:port` target in production.

### Security Headers
The `installKbffSecurityHeaders(config)` helper sets up:
- **HSTS** (if enabled in config)
- **CSP**: Content-Security-Policy
- **X-Frame-Options**: `DENY` (configurable)
- **X-Content-Type-Options**: `nosniff`
- **Referrer-Policy**: `strict-origin-when-cross-origin`

The helper adds the configured CSP alongside existing policies. Browsers apply all CSP policies. It also adds a CSP framing restriction for a visible `DENY` or `SAMEORIGIN` frame header. Other headers are defaults, not enforced minimums. The host must prevent conflicting headers from other components and verify the final response after all plugins and reverse proxies. The proxy does not forward upstream CSP policies.

## Error Handling
The library returns standardized JSON responses for errors:
```json
{
  "error": "unauthorized",
  "details": "User is not authenticated"
}
```

Common error codes:
- `unauthorized`: User is not authenticated.
- `forbidden`: CSRF check failed.
- `invalid_request`: Missing or invalid parameters.
- `authentication_failed`: OIDC token exchange failed.


## Deployment

Check [Maven Central](https://central.sonatype.com/artifact/com.knowledgespike/kbff) for released versions. See the [KBFF user guide](docs/KBFF-USER-DOCS.md) for production deployment requirements and startup troubleshooting.
