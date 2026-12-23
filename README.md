# KBFF - Ktor Backend-for-Frontend Library

[![Build and Test](https://github.com/kevinrjones/kbff/actions/workflows/build.yml/badge.svg)](https://github.com/kevinrjones/kbff/actions/workflows/build.yml)
![Kotlin](https://img.shields.io/badge/kotlin-2.3.20-blue.svg?logo=kotlin)
![Ktor](https://img.shields.io/badge/ktor-3.4.1-blue.svg?logo=ktor)
![JDK](https://img.shields.io/badge/JDK-21-blue.svg)

KBFF is a Ktor library designed to simplify the implementation of the **Backend-for-Frontend (BFF)** pattern using OpenID Connect (OIDC). It manages the complexities of authentication, secure session storage, and request proxying, allowing you to build secure modern web applications.

## Key Features

- **OIDC Integration**: Support for Authorization Code Flow with PKCE (Proof Key for Code Exchange).
- **Secure Session Management**: Server-side sessions using secure, `HttpOnly`, `SameSite` cookies to mitigate XSS and CSRF.
- **Reverse Proxy**: Built-in reverse proxy that automatically injects OIDC Access Tokens into requests forwarded to downstream APIs.
- **Token Lifecycle**: Automatic handling of token expiration and silent refresh using Refresh Tokens.
- **Security Hardening**: Standard security headers (CSP, HSTS, X-Frame-Options, etc.) and CSRF protection for state-changing requests.
- **BFF Endpoints**: Pre-configured routes for `login`, `callback`, `logout`, and retrieving authenticated `user` information.

## Prerequisites

- **Java 21** or higher.
- **Ktor 3.x** or higher.
- A compatible OpenID Connect (OIDC) Identity Provider (e.g., Keycloak, Auth0, Entra ID).

## Installation

Add the dependency to your `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.knowledgespike:kbff:0.4.1")
}
```

## Configuration

Configure the library using the `KbffConfiguration` DSL:

```kotlin
val kbffConfig = KbffConfiguration().apply {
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
        endpoint("/api", "https://downstream-service.com/api/v1")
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

    // 2. Setup Sessions (Required)
    install(Sessions) {
        cookie<KbffSession>("BFF_SESSION", kbffSessionStorage) {
            cookie.path = "/"
            cookie.httpOnly = true
            cookie.secure = true
            cookie.extensions["SameSite"] = "Lax"
        }
    }

    // 3. Apply Security Headers
    installKbffSecurityHeaders(kbffConfig)

    // 4. Configure Authentication Provider
    install(Authentication) {
        kbffOidc("kbff-auth")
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

`InMemoryKbffSessionStorage` is for local development and tests. Use a durable, shared `KbffSessionStorage` implementation in production, especially when you run more than one application instance. Pass the same storage instance to the session cookie and `kbffAuthRoutes`.

KBFF expires an authenticated session after 30 minutes without activity or 8 hours from login. It rejects missing or expired access-token expiry values. The proxy refreshes a token when it expires within 10 seconds; if refresh fails, the local session is cleared and the request is not sent upstream. Logout and refresh failure invalidate the local KBFF session, but do not call an OIDC provider's token-revocation endpoint. An already-issued access token may remain usable at an upstream until it expires or the provider revokes it.

## Built-in Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/bff/login` | `GET` | Initiates the OIDC login flow. Accepts `returnUrl` parameter. |
| `/signin-oidc` | `GET` | OIDC callback handler (configured via `redirectUri`). |
| `/bff/logout` | `POST` | Logs out the user locally and from the IDP. Requires CSRF header. |
| `/bff/user` | `GET` | Returns the current user's claims as JSON. |

## Security

### CSRF Protection
When enabled, all `POST`, `PUT`, `DELETE`, and `PATCH` requests must include a CSRF header. By default, this header is `X-CSRF`.

### OIDC Token Validation
The first login succeeds only when the token response contains a valid ID token. KBFF checks the token signature, expiry, issuer from the discovery document, client audience, and the nonce stored for that login. A missing or invalid ID token, or a missing login nonce, stops the login. KBFF does not store tokens from that failed response in the session.

An ID token is optional in a refresh response. If the provider returns one, KBFF validates it. If the provider omits it, KBFF keeps the session's current ID token and claims. KBFF also keeps the current refresh token when the provider does not return a replacement. A refreshed identity is not yet compared with the original identity; see Workstream 11 in `docs/SECURITY-PLAN-2.md`.

### Authenticated Response Caching
Successful `/bff/user` and proxy responses include `Cache-Control: no-store`. The proxy does not forward upstream cache directives. Configure shared caches to respect this policy; deployment-specific cache behavior still requires verification.

### Proxy Headers and Redirects
The proxy forwards only these end-to-end request headers: `Accept`, `Accept-Charset`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Content-Encoding`, `Content-Language`, `Content-Type`, `If-Match`, `If-Modified-Since`, `If-None-Match`, `If-Range`, `If-Unmodified-Since`, `Range`, and `User-Agent`. It removes browser cookies, caller `Authorization`, CSRF, forwarding, identity, hop-by-hop, and `Connection`-nominated headers. It then sets one `Authorization: Bearer` header from the server-side session. The client frames the body and generates a valid `Content-Length` when it is known; it does not copy framing headers verbatim.

The proxy uses a separate client over the supplied client's HTTP engine. It does not use that client's plugins or default request headers. This prevents a client cookie jar, authentication plugin, or default credential from adding headers to a proxied request. Engine settings, such as TLS trust, still apply. Client plugins, including `HttpTimeout`, do not carry over; configure engine-level timeout limits until proxy-specific timeout settings are available. The proxy does not follow upstream redirects. Configure each proxy endpoint to the final upstream URL and do not rely on client-level redirect or authentication plugins. A custom engine must not add credentials or follow redirects itself. The application owns the supplied client and must close it with the application lifecycle.

### Proxy Path Boundaries
The proxy adds only path segments captured by its route to the configured upstream path. Query values do not change the path. A query parameter named `proxy`, including repeated values, stays in the query string.

The proxy rejects dot segments, embedded slash or backslash characters, control characters, and path segments that still contain `%` after route decoding. This blocks ambiguous and double-encoded path syntax. The proxy encodes each accepted segment separately. Use normal path segments. Safe encoded characters, such as a space, are encoded again before the request is sent upstream.

### Security Headers
The `installKbffSecurityHeaders(config)` helper sets up:
- **HSTS** (if enabled in config)
- **CSP**: Content-Security-Policy
- **X-Frame-Options**: `DENY` (configurable)
- **X-Content-Type-Options**: `nosniff`
- **Referrer-Policy**: `strict-origin-when-cross-origin`

## Error Handling
The library returns standardized JSON responses for errors:
```json
{
  "error": "unauthorized",
  "error_description": "User is not authenticated"
}
```

Common error codes:
- `unauthorized`: User is not authenticated.
- `forbidden`: CSRF check failed.
- `invalid_request`: Missing or invalid parameters.
- `authentication_failed`: OIDC token exchange failed.


## Deployment

 - Look [here](https://central.sonatype.com/publishing/deployments) for deployments, and the **publish** 
 - [here](https://central.sonatype.com/artifact/com.knowledgespike/kbff) for artifacts
