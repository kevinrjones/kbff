# KBFF user guide

This guide explains how to add KBFF to a Ktor server and connect a browser app. It includes examples for Angular and React.

KBFF is a Backend-for-Frontend (BFF) library. The browser uses a session cookie with the Ktor application. The Ktor application uses OpenID Connect (OIDC) to sign in and adds the user's access token to requests sent to configured APIs. The browser does not need to read or store OAuth tokens.

## 1. How the request flow works

1. The browser opens `/bff/login`.
2. KBFF starts the OIDC authorization-code flow with PKCE and redirects the browser to the identity provider.
3. The provider sends the browser to the configured callback, such as `/signin-oidc`.
4. KBFF checks the one-time login transaction, exchanges the code, validates the ID token, and stores the authenticated session on the server.
5. The browser calls `/bff/user` to read allowed claims and the session's CSRF token.
6. The browser calls a same-origin path such as `/api/grounds`. KBFF checks the session and CSRF header, then sends the request to the configured API with one server-side bearer token.

Keep the browser app and the KBFF routes on one origin where possible. For example, serve the SPA and `/bff/*`, `/signin-oidc`, and `/api/*` through `https://stats.example.com`. Do not send access tokens or refresh tokens to browser code.

## 2. Before you start

You need:

- Java 21 or later.
- A Ktor 3.x server.
- An OIDC provider that supports Authorization Code Flow and PKCE with `S256`.
- A registered confidential OIDC client for a server-side web application.
- An API that accepts the access token issued by the provider.
- A same-origin route from the browser app to the Ktor server, or a deliberate cross-origin design with its own CORS and cookie review.

Use the same Ktor version for the KBFF host's Ktor modules and its client engine. The examples below use CIO. You can use another Ktor HTTP engine if it is available to the host application.

## 3. Add the dependencies

Add the current KBFF release and the Ktor modules used by your application. Replace `<kbff-version>` and `<ktor-version>` with versions used by your build.

```kotlin
dependencies {
    implementation("com.knowledgespike:kbff:<kbff-version>")

    implementation("io.ktor:ktor-server-netty:<ktor-version>")
    implementation("io.ktor:ktor-server-auth:<ktor-version>")
    implementation("io.ktor:ktor-server-sessions:<ktor-version>")
    implementation("io.ktor:ktor-server-content-negotiation:<ktor-version>")
    implementation("io.ktor:ktor-serialization-kotlinx-json:<ktor-version>")
    implementation("io.ktor:ktor-client-cio:<ktor-version>")
}
```

If the server already uses Ktor, keep one aligned Ktor version. Add only the modules that the host does not already provide. See the [KBFF artifact on Maven Central](https://central.sonatype.com/artifact/com.knowledgespike/kbff) for released versions.

## 4. Register the OIDC client

Create a web or confidential client in the identity provider. Configure the provider to:

1. Allow Authorization Code Flow.
2. Require or allow PKCE with `S256`.
3. Register the exact KBFF callback URI. For example, `https://stats.example.com/signin-oidc`.
4. Register the exact post-logout URI. For example, `https://stats.example.com/`.
5. Issue an access token for each API scope that KBFF must call.
6. Keep the client secret on the server. Do not put it in an Angular or React environment file.

The callback URI must match `redirectUri`, including scheme, host, port, path, and trailing slash rules used by your provider. The post-logout URI must match `postLogoutRedirectUri` in the same way. The identity provider decides whether it returns automatically or shows a logged-out page after logout.

`authority` is the expected issuer. `discoveryUrl` is the URL of that issuer's OIDC discovery document. KBFF checks the discovered issuer and the token issuer. Provider endpoints must use HTTPS in production. If a valid provider publishes its keys, UserInfo, or token endpoint on another origin, add only that exact origin to `allowedEndpointOrigins` after review.

The default client authentication method is `CLIENT_SECRET_BASIC`. Use `CLIENT_SECRET_POST` only if the provider requires it. Use `NONE` only for an intentionally public client. KBFF does not retry with a weaker client method after an authentication error.

## 5. Configure and install KBFF in Ktor

The following example shows the main pieces in one Ktor module. It is a single-instance development example because it uses in-memory storage. Do not deploy it as-is. The identity provider, API URLs, client ID, and secret are examples. Use your own values.

```kotlin
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.presentation.auth.installKbffSecurityHeaders
import com.knowledgespike.feature.kbff.presentation.auth.kbffOidc
import com.knowledgespike.feature.kbff.presentation.route.kbffAuthRoutes
import com.knowledgespike.feature.kbff.presentation.route.kbffProxyRoutes
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopped
import io.ktor.server.application.install
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.authenticate
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.sessions.Sessions
import io.ktor.server.sessions.cookie

fun Application.module() {
    val oidcClientSecret = System.getenv("OIDC_CLIENT_SECRET")
        ?: error("Set OIDC_CLIENT_SECRET before starting the server")

    val kbffConfig = KbffConfiguration().apply {
        environment(isProduction = false)
        oidc {
            authority = "https://identity.example.com/realms/stats"
            discoveryUrl = "https://identity.example.com/realms/stats/.well-known/openid-configuration"
            clientId = "stats-web"
            clientSecret = oidcClientSecret
            scopes = listOf("openid", "profile", "email", "stats-api")
            redirectUri = "https://stats.example.com/signin-oidc"
            postLogoutRedirectUri = "https://stats.example.com/"
            // Add an exact HTTPS origin only if the provider uses another origin.
            // allowedEndpointOrigins = listOf("https://keys.example.net")
        }
        proxy {
            endpoint(
                path = "/api",
                targetUrl = "https://api.example.com/v1"
                // GET and HEAD are allowed by default. A custom set replaces them.
            )
        }
        security {
            enableCsrf = true
            csrfHeaderName = "X-CSRF"
            exposedClaims = listOf("sub", "name", "email", "roles")
            hsts = false // Local development only. Enable HSTS on the HTTPS deployment.
        }
    }

    // This example uses process-local storage. See the production checklist before deployment.
    val sessionStorage = InMemoryKbffSessionStorage()
    val httpClient = HttpClient(CIO)
    val oidcService = OidcService(httpClient, kbffConfig)

    // The host application owns and closes the original client.
    environment.monitor.subscribe(ApplicationStopped) {
        httpClient.close()
    }

    install(ContentNegotiation) {
        json()
    }
    install(Sessions) {
        cookie<KbffSession>("BFF_SESSION", sessionStorage) {
            cookie.path = "/"
            cookie.httpOnly = true
            cookie.secure = false // Local HTTP only. Use true and "__Host-BFF_SESSION" in production.
            cookie.maxAgeInSeconds = 0 // Session-scoped cookie (production requires 0 or <= 28800s).
            cookie.extensions["SameSite"] = "Lax"
        }
    }
    installKbffSecurityHeaders(kbffConfig)
    install(Authentication) {
        kbffOidc("kbff-auth", kbffConfig)
    }

    routing {
        kbffAuthRoutes(
            oidcService = oidcService,
            configuration = kbffConfig,
            sessionStorage = sessionStorage
        )
        kbffProxyRoutes(
            configuration = kbffConfig,
            httpClient = httpClient,
            oidcService = oidcService
        )

        // Use the provider to protect Ktor routes that are not proxy routes.
        authenticate("kbff-auth") {
            get("/private") {
                call.respondText("This route requires a valid KBFF session")
            }
        }
    }
}
```

### Session storage requirements

Use the **same `KbffSessionStorage` instance** in the Ktor `cookie<KbffSession>` provider and in `kbffAuthRoutes`. Do not use `cookie<KbffSession>("BFF_SESSION")` without a server-side storage argument. A value-based cookie can contain access tokens, refresh tokens, and claims. KBFF rejects value-based sessions for login and authentication.

`InMemoryKbffSessionStorage` is process-local and intended for development and tests. A production app can also use it when exactly one application process runs and `kbffAuthRoutes` sets `allowSingleInstanceProduction = true`. Keep session revocation tracking enabled. The store has a limit of 2,000 entries and 32 KiB per serialized session. It expires sessions after 30 minutes idle or 8 hours absolute. Revocation tombstones remain until process exit; when the tombstone limit is reached, new session writes and additional revocations fail closed. It is not shared across instances and loses data on restart.

For multiple production processes, implement `KbffSessionStorage` with a durable, shared store. It must support `read`, `write`, and `invalidate`. It must also implement `consume` as an atomic read-and-delete operation across all application instances when used for login transactions. The default `consume` implementation fails closed, so callback processing will fail if the transaction store does not provide atomic consumption.

For one production process, use the built-in process-local coordinator with the explicit opt-in:

```kotlin
kbffAuthRoutes(
    oidcService = oidcService,
    configuration = kbffConfig,
    sessionStorage = sessionStorage,
    allowSingleInstanceProduction = true
)
```

Use the same `InMemoryKbffSessionStorage` instance for the Ktor session cookie and `sessionStorage`. Keep its revocation tracking enabled. The default login transaction store is in memory. Do not run multiple processes, replicas, or overlapping old and new processes during deployment. A restart removes sessions and pending logins; users must sign in again. This opt-in keeps all other production security checks, including HTTPS endpoints and secure `__Host-` cookies.

For multiple production processes, `kbffAuthRoutes` requires a host-supplied `loginCoordinator` whose `supportsDistributedCoordination` is `true`. Its registration, callback commit, and revocation operations must be linearizable across instances and survive restarts. KBFF does not include a distributed coordinator. Pass shared atomic `loginTransactionStorage` if callbacks can reach another instance; otherwise that callback fails closed.

Use HTTPS in production. In production mode (`isProduction = true`), KBFF validates at startup that the `KbffSession` cookie uses the `__Host-` prefix, `HttpOnly`, `Secure`, `path = "/"`, no `Domain` attribute, `SameSite=Lax` or `SameSite=Strict`, and `cookie.maxAgeInSeconds = 0` (session-scoped) or at most `28800` seconds (8 hours, rather than Ktor's 7-day default). In a multi-process deployment, every instance that can receive callbacks or browser requests must use the shared store.

### Production deployment checklist

- Keep production mode enabled. Production OIDC and proxy URLs must use HTTPS.
- Use a session cookie name that starts with `__Host-`, with `Secure`, `HttpOnly`, `Path=/`, no `Domain`, `SameSite=Lax` or `SameSite=Strict`, and a session lifetime or a maximum age of 8 hours.
- For exactly one application process, set `allowSingleInstanceProduction = true` on `kbffAuthRoutes`. Use the built-in process-local coordinator, an `InMemoryKbffSessionStorage` session store with revocation tracking enabled, and an in-memory login transaction store.
- Run only one process. Stop the old process before starting its replacement. A restart loses active sessions and pending logins; users must sign in again.
- For multiple processes, replicas, or overlapping deployments, do not enable the single-instance option. Supply shared session and login-transaction storage plus a host-supplied coordinator with linearizable registration, callback commit, and revocation. The transaction store must provide atomic `consume` across instances.
- Treat browser-to-ingress TLS and application-to-API TLS as separate connections. A public HTTPS endpoint does not make a Docker-internal HTTP connection secure. Configure the application to use an HTTPS API hostname that it can resolve and validate.

The single-instance option only relaxes the shared-coordinator startup requirement. It does not relax HTTPS, cookie, CSRF, or other production checks.

### Local HTTP development

Production mode is the default. It requires valid HTTPS URLs for the OIDC issuer, discovery document, callback, post-logout URI, and proxy targets. For a trusted local-only setup, set `environment(isProduction = false)`, use loopback URLs, and explicitly allow the loopback origin if the provider endpoint policy requires it. Set the session cookie's `secure` flag to `false` only for local HTTP; keep `HttpOnly` and `SameSite=Lax` enabled.

For example, use the same local origin consistently:

```kotlin
environment(isProduction = false)
oidc {
    authority = "http://localhost:9000"
    discoveryUrl = "http://localhost:9000/.well-known/openid-configuration"
    redirectUri = "http://localhost:8080/signin-oidc"
    postLogoutRedirectUri = "http://localhost:8080/"
    allowedEndpointOrigins = listOf("http://localhost:9000")
}
```

Keep this setting out of deployed configuration. `oidc.sslTrustAll` is deprecated and always fails validation; use `oidc.sslCertificatePath` and `kbffConfig.createOidcTrustManager()` on a dedicated OIDC `HttpClient` when testing against a private CA, and pass a separate `HttpClient` to `kbffProxyRoutes`. Local HTTP may also be unsuitable when the identity provider does not accept a loopback callback or when the browser's cookie policy blocks the chosen setup.

KBFF rejects HTTPS OIDC URLs with IP-literal hosts. The host must still configure the injected OIDC HTTP engine to verify DNS hostnames. `sslCertificatePath` does not configure the host's discovery, token, PAR, or UserInfo engine.

## 6. Configure a proxy endpoint

Each endpoint maps a local path prefix to a configured upstream base URL. For example, `/api/grounds/12` can be forwarded below the configured `/v1` path. KBFF authenticates the browser session, refreshes a near-expired token when possible, and sends one `Authorization: Bearer` header to the upstream.

```kotlin
proxy {
    endpoint(path = "/api/grounds", targetUrl = "https://grounds.example.com/v1")
    endpoint(
        path = "/api/admin",
        targetUrl = "https://admin.example.com/api",
        safeMethods = emptySet()
    )
}
```

Proxy `GET` and `HEAD` are enabled by default. `OPTIONS` is disabled unless it is listed. A custom `safeMethods` set replaces the defaults, so `emptySet()` disables both `GET` and `HEAD`; use `setOf("GET", "HEAD", "OPTIONS")` if all three are safe for that upstream. Only use these methods when the downstream operation does not change state. Safe methods do not require the CSRF header.

All other proxy methods require the configured CSRF header when CSRF is enabled. The proxy does not forward the browser's cookies, caller `Authorization`, CSRF header, or identity and forwarding headers. It uses an explicit request-header allowlist and adds the session bearer token itself. It does not follow upstream redirects. Configure an endpoint to the final upstream URL; do not rely on an upstream redirect to another host.

The proxy preserves query values separately from the path and rejects unsafe path segments. It requests identity encoding and rejects encoded upstream responses, so the 25 MiB size cap applies to the forwarded response bytes. Defaults are 25 MiB per response, 30 seconds per request, 100 concurrent requests globally, 10 per session, and 20 per principal. You can change these values inside `proxy { ... }` with `maxResponseBytes`, `requestTimeoutMillis`, `maxConcurrentRequests`, `maxConcurrentRequestsPerSession`, and `maxConcurrentRequestsPerPrincipal`. All concurrency limits are local to one route installation.

## 7. Browser endpoints and response shapes

| Endpoint | Method | Purpose |
|---|---|---|
| `/bff/login?returnUrl=%2F` | `GET` | Starts OIDC login. `returnUrl` must be a safe relative path. |
| `/signin-oidc` | `GET` | Receives the provider callback. Register the absolute URI from `redirectUri`. |
| `/bff/user` | `GET` | Returns the allowed claims and the current CSRF token. Returns `401` without a valid session. |
| `/bff/logout` | `POST` | Clears the local session and, when available, starts provider logout. Requires the CSRF header. |
| `/api/...` | varies | Proxies to a configured API endpoint. Requires an authenticated session. |

`GET /bff/user` returns JSON in this shape:

```json
{
  "claims": [
    { "type": "sub", "value": "user-123", "valueType": null },
    { "type": "email", "value": "user@example.com", "valueType": null },
    { "type": "bff:logout_url", "value": "/bff/logout", "valueType": null }
  ],
  "csrfToken": "a-session-specific-value"
}
```

Only claim names in `security.exposedClaims` are returned. The default list contains common profile and role claims. Provider claims beginning with `bff:` are reserved. Add only claims that your frontend needs. The endpoint returns `Cache-Control: no-store`.

Use the `csrfToken` value exactly as returned. Do not use a fixed value such as `1`. Do not put the token in a URL, log it, or store it in `localStorage` or `sessionStorage`. Keep it in memory and send it only to your own same-origin KBFF routes.

## 8. Angular example

This example uses Angular's `HttpClient`. It keeps the CSRF token in the service's memory. It sends mutations only to the same-origin `/api/grounds` route. Adapt the API method and response types to your application.

```typescript
import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable, switchMap, tap, catchError, throwError } from 'rxjs';

interface BffClaim {
  type: string;
  value: string;
  valueType: string | null;
}

interface BffUser {
  claims: BffClaim[];
  csrfToken: string;
}

interface LogoutResponse {
  redirectUrl: string;
}

@Injectable({ providedIn: 'root' })
export class BffService {
  private csrfToken?: string;

  constructor(private readonly http: HttpClient) {}

  login(returnUrl = '/'): void {
    const query = encodeURIComponent(returnUrl);
    window.location.assign(`/bff/login?returnUrl=${query}`);
  }

  loadUser(): Observable<BffUser> {
    return this.http.get<BffUser>('/bff/user').pipe(
      tap(user => this.csrfToken = user.csrfToken)
    );
  }

  updateGrounds(payload: unknown): Observable<unknown> {
    return this.withCsrf(token => this.http.post(
      '/api/grounds',
      payload,
      { headers: new HttpHeaders({ 'X-CSRF': token }) }
    ));
  }

  logout(): Observable<LogoutResponse> {
    return this.withCsrf(token => this.http.post<LogoutResponse>(
      '/bff/logout',
      null,
      {
        headers: new HttpHeaders({
          'X-CSRF': token,
          'Accept': 'application/json'
        })
      }
    ).pipe(
      tap(({ redirectUrl }) => {
        this.csrfToken = undefined;
        window.location.assign(redirectUrl);
      }),
      catchError(error => {
        // A provider setup error can happen after KBFF clears the local session.
        this.csrfToken = undefined;
        return throwError(() => error);
      })
    ));
  }

  private withCsrf<T>(send: (token: string) => Observable<T>): Observable<T> {
    if (this.csrfToken) {
      return send(this.csrfToken);
    }
    return this.loadUser().pipe(
      switchMap(user => send(user.csrfToken))
    );
  }
}
```

Call `loadUser()` after the app starts if it needs to display the signed-in user. Call `updateGrounds()` for the protected mutation and `logout()` from the menu action. Handle request errors in the component. When login returns to the SPA, the page reloads and the service reads the new session token from `/bff/user` as needed.

Do not register an interceptor that adds a constant `X-CSRF: 1`. If you use an interceptor, it must add the current token only to same-origin KBFF requests and must not attach it to external URLs. A same-origin relative URL is the simplest boundary. Same-origin browser requests send the session cookie automatically.

## 9. React example

This example uses `fetch`. It keeps the CSRF token in module memory. The API functions use relative paths, so the token and cookie go only to this application's origin.

```tsx
import { useEffect, useState } from 'react';

type BffClaim = { type: string; value: string; valueType: string | null };
type BffUser = { claims: BffClaim[]; csrfToken: string };
type LogoutResponse = { redirectUrl: string };

let csrfToken: string | undefined;

async function loadUser(): Promise<BffUser> {
  const response = await fetch('/bff/user', {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' }
  });
  if (!response.ok) throw new Error('Could not load the signed-in user');
  const user = await response.json() as BffUser;
  csrfToken = user.csrfToken;
  return user;
}

function login(returnUrl = '/'): void {
  window.location.assign(`/bff/login?returnUrl=${encodeURIComponent(returnUrl)}`);
}

async function updateGrounds(payload: unknown): Promise<void> {
  const token = csrfToken ?? (await loadUser()).csrfToken;
  const response = await fetch('/api/grounds', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF': token
    },
    body: JSON.stringify(payload)
  });
  if (!response.ok) throw new Error('The update failed');
}

async function logout(): Promise<void> {
  const token = csrfToken ?? (await loadUser()).csrfToken;
  const response = await fetch('/bff/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'X-CSRF': token,
      Accept: 'application/json'
    }
  });

  if (!response.ok) {
    csrfToken = undefined;
    throw new Error('Logout failed. The local session may already be cleared.');
  }
  const result = await response.json() as LogoutResponse;
  csrfToken = undefined;
  window.location.assign(result.redirectUrl);
}

export function AccountControls() {
  const [user, setUser] = useState<BffUser | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadUser().then(setUser).catch(() => setUser(null));
  }, []);

  if (!user) {
    return <button onClick={() => login('/')}>Sign in</button>;
  }

  return (
    <div>
      <button onClick={() => updateGrounds({ name: 'Example ground' })
        .catch(() => setError('Could not update grounds'))}>
        Save grounds
      </button>
      <button onClick={() => logout().catch(() => setError('Logout failed'))}>
        Sign out
      </button>
      {error && <p role="alert">{error}</p>}
    </div>
  );
}
```

In a larger React app, put the user and CSRF token in an in-memory context or a query/cache layer. Clear it on logout and when the session becomes unauthorized. Do not put the token in browser storage. Do not add the CSRF header to requests to a third-party API; call that API through a configured KBFF proxy route instead.

## 10. Logout behavior

`POST /bff/logout` requires the same CSRF token returned by `/bff/user`. By default, success is an HTTP redirect. For a JavaScript client, send `Accept: application/json`; a successful response is `200` with `{"redirectUrl":"..."}` and `Cache-Control: no-store`. Navigate to that URL after the response. Do not use `GET` for logout.

### Configure the provider return

Set `postLogoutRedirectUri` to the page users should see after sign-out. Register the same URI for the OIDC client at the identity provider. The values must match exactly, including the scheme, host, port, path, and trailing slash. For example:

```kotlin
oidc {
    postLogoutRedirectUri = "https://stats.example.com/"
}
```

KBFF uses the provider's discovered `end_session_endpoint`. It adds `post_logout_redirect_uri` to the logout request. `includeIdTokenHintInLogout` is `false` by default. If your provider requires an ID-token hint, set it to `true`:

```kotlin
oidc {
    postLogoutRedirectUri = "https://stats.example.com/"
    includeIdTokenHintInLogout = true
}
```

When enabled and the session has an ID token, KBFF sends it as `id_token_hint`. If no ID token is available, KBFF uses `client_id` when it is set. Keep the hint disabled unless the provider requires it. The ID token is in the provider logout URL's query string. It can be visible to browser code, browser history, and access logs. Do not log or store the full URL. Configure access logs and monitoring to omit query parameters from logout URLs.

The provider controls its confirmation screen and final navigation. An ID-token hint does not guarantee that the provider will skip a confirmation page or return to your application. If logout stays on an identity-provider page, check the registered post-logout URI and the provider's client logout settings. Also check that the browser client follows the `redirectUrl` from KBFF.

If `postLogoutRedirectUri` is empty or the provider does not publish an `end_session_endpoint`, KBFF clears the local session and uses `/` as `redirectUrl`. If provider metadata cannot be loaded or the configured URI is invalid, KBFF clears the local session and returns an error. A CSRF failure returns `403` and does not clear the session.

## 11. Security and lifecycle behavior

### OIDC and tokens

- KBFF uses state, nonce, PKCE with `S256`, and a one-time server-side login transaction.
- An initial login requires a valid ID token. KBFF validates its signature, expiry, issuer, audience, authorized party, not-before time, and nonce before it creates an authenticated session. By default, only the configured client ID is trusted in `aud`; use `oidc.trustedIdTokenAudiences` for exact additional audiences. A multi-audience token must set `azp` to this client. A future `nbf` is allowed up to 60 seconds for clock skew.
- The UserInfo subject must match the validated ID-token subject.
- Tokens remain on the server. The proxy refreshes an access token when it expires within 10 seconds if a refresh token is available.
- A refresh response must contain a replacement ID token. KBFF validates its signature and identity claims. A missing ID token requires reauthentication; KBFF does not reuse stale identity or authorization claims. The current refresh token is retained when the provider does not return a replacement. A returned ID token must match the existing issuer, subject, and audience.
- A missing or expired access-token expiry is not accepted as an authenticated session. Sessions expire after 30 minutes idle or 8 hours absolute.
- Login transactions are stored separately from authenticated sessions with a 5-minute TTL. Apply rate limiting to `/bff/login` at your reverse proxy or edge layer to reduce unauthenticated login-flood traffic. When running behind a TLS-terminating reverse proxy, install Ktor's `ForwardedHeaders` or `XForwardedHeaders` plugin only if the proxy strips untrusted forwarding headers, and configure `useLastProxy()` or `skipKnownProxies(...)` instead of trusting the leftmost `X-Forwarded-For` value. Adjust `maxLoginStartsPerWindow` on `kbffAuthRoutes` when legitimate users share a proxy or NAT address.

### CSRF

CSRF is enabled by default. The default header is `X-CSRF`; set `security { csrfHeaderName = "..." }` to use another name. When enabled, unsafe proxy methods and logout require a header that exactly matches the current session token. `GET`, `HEAD`, and `OPTIONS` bypass this check. Confirm they do not change state in every downstream API.

### Security headers

`installKbffSecurityHeaders(kbffConfig)` installs the configured HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, Permissions Policy, and Referrer Policy headers. Defaults include HSTS, a restrictive same-origin CSP, `DENY` framing, and `nosniff`. Review the CSP against your SPA, assets, and identity-provider needs. Enable HSTS only when the public site uses HTTPS; `includeSubDomains` affects all subdomains.

### Proxy response and request handling

The proxy uses an isolated client over the supplied client's HTTP engine. It does not inherit client plugins, cookies, default headers, or redirect behavior. The proxy replaces caller `Accept-Encoding` with `identity` and rejects encoded upstream responses with `502`, so the response-byte cap applies to the forwarded representation. The application owns the supplied client and should close it on shutdown. Configure engine-level connection and TLS timeouts as well as KBFF's proxy request timeout.

The proxy does not forward `Set-Cookie` from upstream. HTML, XHTML, and SVG responses are forced to download and receive sandbox and `nosniff` headers. Authenticated proxy responses and `/bff/user` use `Cache-Control: no-store`. An unknown-length response that exceeds the configured body limit after streaming starts can be truncated.

## 12. Common errors and troubleshooting

| Symptom | Check |
|---|---|
| Startup says an OIDC URL must use HTTPS | Production mode is the default. Use real HTTPS URLs in production. For local loopback-only HTTP, set `environment(isProduction = false)` and configure the allowed local origin. |
| Startup says a proxy endpoint must use HTTPS and a valid host | Set the proxy target to an HTTPS URL with a valid hostname. Make sure the app container can resolve the hostname and validate its certificate; TLS to an ingress does not secure a separate HTTP connection from the app to an API. |
| Startup says the production `KbffSession` cookie name must use the `__Host-` prefix | Use a `__Host-` cookie name and set `Secure`, `HttpOnly`, `Path=/`, no `Domain`, `SameSite=Lax` or `SameSite=Strict`, and a session lifetime or a maximum age of 8 hours. |
| Startup says production requires a shared, linearizable login coordinator | For one process only, set `allowSingleInstanceProduction = true` and use the built-in in-memory coordinator, revocation-tracking in-memory session storage, and in-memory login transaction storage. For multiple processes, provide a genuinely shared linearizable coordinator and shared stores; the library does not include a distributed coordinator. |
| `/bff/login` returns `session_configuration_error` | Install `Sessions` with `cookie<KbffSession>(sessionCookieName, sessionStorage)` and pass that exact storage instance to `kbffAuthRoutes`. In production, `sessionCookieName` must start with `__Host-`. Do not use value-based sessions. |
| Callback rejects the login transaction | Check callback URI, cookies, storage availability, and provider state. In production, every instance must use shared storage with atomic `consume`. |
| `/bff/user` returns `401` | The session may not exist, may have expired, or its access token may be expired. Check that the browser sends its session cookie and that the same server-side store is used. |
| A protected `POST`, `PUT`, `PATCH`, or `DELETE` returns `403` | Load `/bff/user`, use its current `csrfToken` as the configured header value, and do not send a fixed value such as `1`. Check that the request is same-origin. |
| `POST /bff/logout` returns `403` | The method needs the current CSRF header. A CSRF failure does not clear the session. GET logout is not supported. |
| Logout reaches the provider but does not return to the SPA | Check the exact registered `postLogoutRedirectUri`, including scheme, port, path, and trailing slash. The identity provider controls the logged-out page and automatic redirect. |
| Proxy returns `405` | Check `safeMethods`. `GET` and `HEAD` are enabled by default. A custom set replaces these defaults; `OPTIONS` must be added explicitly. |
| Proxy returns `401`, `502`, `503`, `504`, or `413` | Check the session and token expiry, configured upstream URL, engine connectivity, concurrent request limit, timeout, and response size limit. KBFF does not follow upstream redirects. |

Do not include full callback URLs, query strings, cookies, CSRF values, tokens, or provider logout URLs in bug reports. They can contain credentials or personal data.

## 13. Configuration reference

| Setting | Default or purpose |
|---|---|
| `environment(isProduction = ...)` | Production is the default. Production requires HTTPS OIDC and proxy URLs; `oidc.sslTrustAll = true` is deprecated and fails fast in all modes. |
| `oidc.sslCertificatePath` | Optional PEM path for private OIDC CA anchors; combine with `kbffConfig.createOidcTrustManager()` on a dedicated OIDC `HttpClient` separate from `kbffProxyRoutes`. |
| `oidc.authority` | Expected issuer from the provider. |
| `oidc.discoveryUrl` | OIDC discovery document URL. |
| `oidc.clientId`, `oidc.clientSecret` | Server-side client credentials. Keep the secret outside source control. |
| `oidc.scopes` | Defaults to `openid` and `profile`; add API scopes required by the provider. |
| `oidc.redirectUri` | Absolute callback URI registered at the provider. Default callback path is `/signin-oidc`. |
| `oidc.postLogoutRedirectUri` | Absolute return URI registered at the provider. |
| `oidc.allowedEndpointOrigins` | Exact additional provider origins. Use origins only; do not use wildcards. |
| `oidc.trustedIdTokenAudiences` | Exact additional ID-token audiences. Multi-audience tokens must set `azp` to the configured client ID. |
| `oidc.clientAuthenticationMethod` | Defaults to `CLIENT_SECRET_BASIC`; use `CLIENT_SECRET_POST` or `NONE` only when required. |
| `kbffAuthRoutes(allowSingleInstanceProduction = ...)` | Defaults to `false`. Set to `true` only for one process using the built-in coordinator, revocation-tracking in-memory session storage, and in-memory login transaction storage. It does not support overlapping deployments or multiple processes. |
| `kbffAuthRoutes(loginCoordinator = ...)` | Multi-process production requires a host-supplied coordinator with shared, linearizable registration, callback commit, and revocation. KBFF does not include a distributed implementation. |
| `security.enableCsrf` | Defaults to `true`. Keep enabled for browser sessions. |
| `security.csrfHeaderName` | Defaults to `X-CSRF`. |
| `security.exposedClaims` | Claim names returned by `/bff/user`; defaults to common profile and role names. |
| `proxy.endpoint(path, targetUrl, safeMethods)` | Maps a local path prefix to one configured upstream base URL. `GET` and `HEAD` are the default safe methods. |
| `proxy.maxResponseBytes` | Defaults to 25 MiB per response. |
| `proxy.requestTimeoutMillis` | Defaults to 30,000 milliseconds. |
| `proxy.maxConcurrentRequests` | Defaults to 100. |
| `proxy.maxConcurrentRequestsPerSession` | Defaults to 10. |
| `proxy.maxConcurrentRequestsPerPrincipal` | Defaults to 20; also bounds refreshes across sessions for that identity. |

For release information, see the [README](../README.md) and [Maven Central](https://central.sonatype.com/artifact/com.knowledgespike/kbff).
