### kbff (Kotlin Backend-for-Frontend) Library Documentation

The `kbff` library provides Ktor-based infrastructure for building a Backend-for-Frontend (BFF) with OpenID Connect (OIDC) authentication, secure request proxying, and comprehensive security headers.

---

### Key Features

- **OIDC Authentication**: Built-in routes for login, callback, and logout using standard OIDC flows (including PKCE).
- **Secure Proxying**: Automatically proxy requests to downstream APIs while injecting Bearer tokens and managing token refresh.
- **Security Headers**: Easy configuration of HSTS, CSP, X-Frame-Options, and more.
- **CSRF Protection**: Optional, configurable CSRF header verification for state-changing requests (POST, PUT, DELETE, etc.).
- **User Information**: Endpoint to expose authenticated user claims to the frontend.

---

### Configuration

The library uses a DSL-based configuration model via the `KbffConfiguration` class.

#### OIDC Configuration

```kotlin
val config = KbffConfiguration().apply {
    environment(isProduction = false) // Local development only
    oidc {
        authority = "https://identity-server"
        discoveryUrl = "https://identity-server/.well-known/openid-configuration"
        clientId = "your-client-id"
        clientSecret = "your-client-secret"
        scopes = listOf("openid", "profile", "api-scope")
        redirectUri = "https://your-app/signin-oidc"
        postLogoutRedirectUri = "https://your-app/"
    }
}
```

- `authority`: The expected OIDC issuer URL. Use HTTPS in production.
- `discoveryUrl`: The URL to the OIDC discovery document.
- `clientId` & `clientSecret`: Your application credentials.
- `scopes`: The list of scopes to request.
- `redirectUri`: The URI where the provider will redirect after authentication.
- `postLogoutRedirectUri`: The URI to redirect to after logout.

#### Security Configuration

```kotlin
    security {
        enableCsrf = true
        csrfHeaderName = "X-BFF-CSRF"
        hsts = true
        hstsIncludeSubdomains = true
        csp = "default-src 'self'; ..."
        frameOptions = "DENY"
        contentTypeOptions = "nosniff"
        permissionsPolicy = "geolocation=()"
    }
```

- `enableCsrf`: If true, POST, PUT, DELETE, and PATCH requests require a CSRF header matching the session's token.
- `csrfHeaderName`: The name of the header expected (default: `X-BFF-CSRF`).
- `hsts`: Enable HTTP Strict Transport Security (HSTS).
- `csp`: Define your Content-Security-Policy.
- `frameOptions`: Set the `X-Frame-Options` header.
- `contentTypeOptions`: Set the `X-Content-Type-Options` header.

#### Proxy Configuration

```kotlin
    proxy {
        endpoint(
            path = "/api/v1",
            targetUrl = "https://downstream-service/v1"
        )
        endpoint(path = "/api/v2", targetUrl = "https://another-service/v2")
    }
```

- Each `endpoint` maps a local path prefix to a downstream target URL. Requests to these paths will include the authenticated user's access token in the `Authorization: Bearer` header.
- In production, OIDC and proxy endpoints must use HTTPS. Proxy `GET` and `HEAD` are allowed by default; `OPTIONS` requires an explicit `safeMethods` entry. Set `safeMethods = emptySet()` to disable `GET` and `HEAD`. A custom set replaces the defaults, so include both methods when enabling another safe method and keeping them enabled.
- Safe methods do not require the CSRF header. Confirm that each downstream `GET`, `HEAD`, and `OPTIONS` operation is read-only before exposing its endpoint through the BFF. Serialized endpoint configurations that omit `safeMethods` now allow `GET` and `HEAD`; explicit method sets are unchanged.

---

### Installation and Setup

Configure `Sessions` with a server-side store before you register the KBFF routes. Use the same store for both the session cookie and the auth routes.

```kotlin
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import io.ktor.server.sessions.*

val kbffSessionStorage = InMemoryKbffSessionStorage()

install(Sessions) {
    cookie<KbffSession>("BFF_SESSION", kbffSessionStorage) {
        cookie.path = "/"
        cookie.httpOnly = true
        cookie.secure = true
        cookie.extensions["SameSite"] = "Lax"
    }
}
```

`InMemoryKbffSessionStorage` is for local development and tests. Use a durable, shared `KbffSessionStorage` implementation in production. Do not configure a value-based `cookie<KbffSession>` without a storage argument. Its browser cookie can contain tokens and claims. KBFF rejects value-based sessions for login and authentication.

Login state and PKCE data use a separate server-side transaction. A production `KbffSessionStorage` must implement atomic `consume` across application instances. A store without this operation fails closed on callbacks.

Login state, nonce, and verifier are stored separately from the authenticated session. A production `KbffSessionStorage` must implement atomic `consume` across instances. A store without this operation rejects callbacks.

1. **Install Security Headers**:
   Apply security headers to your Ktor application.
   ```kotlin
   application.installKbffSecurityHeaders(kbffConfiguration)
   ```

2. **Configure Authentication**:
   Define the authentication provider in your security setup.
   ```kotlin
   install(Authentication) {
       kbffOidc(kbffConfiguration)
   }
   ```

3. **Register Routes**:
   Add the authentication and proxy routes to your routing configuration.
   ```kotlin
   routing {
       kbffAuthRoutes(
           oidcService = oidcService,
           configuration = kbffConfiguration,
           sessionStorage = kbffSessionStorage
       )
       
       kbffProxyRoutes(
           configuration = kbffConfiguration,
           httpClient = httpClient,
           oidcService = oidcService
       )
   }
   ```

---

### Built-in Endpoints

- `GET /bff/login?returnUrl=...`: Initiates the OIDC login flow.
- `GET /signin-oidc`: The callback endpoint for the OIDC provider (as configured in `redirectUri`).
- `POST /bff/logout`: Logs out locally and, if configured, from the OIDC provider. Send the `csrfToken` from `/bff/user` in the configured CSRF header. Do not put it in a URL. GET logout is not supported. The route redirects by default. Send `Accept: application/json` to receive `{"redirectUrl":"..."}` instead.
- `GET /bff/user`: Returns only claims listed in `security.exposedClaims`. The `bff:` claim prefix is reserved.

---

### Token Management

The library automatically manages access tokens for proxied requests:
- If an access token is expired or close to expiration (within 10 seconds), and a refresh token is available, it will automatically attempt a token refresh.
- If the refresh succeeds, the new tokens are stored in the session and used for the current and future requests.
- If refresh fails, the request is rejected (401), and the user may need to re-authenticate.

### CSRF Protection

When `enableCsrf` is active, all state-changing requests (POST, PUT, DELETE, PATCH) must include a header matching the session's `csrfToken`. The token can be retrieved from the `/bff/user` endpoint. Do not put it in a URL.

To control browser navigation after logout, send `Accept: application/json` and use the returned `redirectUrl`:

```javascript
const userResponse = await fetch('/bff/user');
if (!userResponse.ok) throw new Error('Could not load the current session');
const { csrfToken } = await userResponse.json();

const response = await fetch('/bff/logout', {
  method: 'POST',
  headers: { 'X-BFF-CSRF': csrfToken, 'Accept': 'application/json' }
});
if (!response.ok) throw new Error('Logout could not be completed');

const { redirectUrl } = await response.json();
window.location.assign(redirectUrl);
```

Use the CSRF header name configured by your application. If provider logout is not configured, `redirectUrl` is `/`. The URL may contain an ID-token hint. Do not log or store it. The response uses `Cache-Control: no-store`. If provider logout setup fails, KBFF clears the local session before it returns an error. A CSRF failure does not clear the session.

```http
POST /api/v1/update-data
X-BFF-CSRF: <your-session-csrf-token>
Content-Type: application/json

{ ... }
```
