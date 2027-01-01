### The BFF (Backend-for-Frontend) Model in OIDC

The **Backend-for-Frontend (BFF)** pattern is an architectural approach where a dedicated backend server acts as an intermediary between a frontend application (like an Angular SPA) and its downstream services (like Identity Servers and APIs). When combined with **OpenID Connect (OIDC)**, the BFF becomes a critical security boundary.

---

### 1. Core Components and OIDC Flow

In a traditional OIDC setup for a Single Page Application (SPA), the browser handles the entire authentication flow. In a BFF model, the backend takes over these responsibilities:

*   **Authorization Code Flow with PKCE:** The BFF initiates the OIDC handshake. It redirects the user to the Identity Provider (IdP), handles the authorization code exchange for tokens (Access, ID, and Refresh tokens), and performs the **Proof Key for Code Exchange (PKCE)** validation server-side.
*   **Token Storage:** Tokens are not sent to browser application code. They stay in server-side session storage. The host chooses the storage implementation and its encryption and durability properties; the built-in in-memory store is process-local and is not durable.
*   **Secure Session:** The BFF uses an `HttpOnly` session cookie instead of a browser-held JWT (JSON Web Token). In production, the cookie must also use `Secure`, `SameSite`, and the `__Host-` prefix with the required path and domain settings.

---

### 2. Role of the BFF

#### Security Token Management
The BFF is the "token owner." It keeps sensitive Access and Refresh tokens off the client's machine, where they would be vulnerable to exfiltration. It manages the token lifecycle, including:
*   **Acquisition:** Fetching tokens from the IdP.
*   **Renewal:** Using Refresh tokens to get new Access tokens without user intervention.
*   **Local logout:** Clearing the BFF session when the user logs out. KBFF does not call an OIDC provider's token-revocation endpoint, so an access token may remain usable at an upstream until it expires or the provider revokes it.

#### Session Management
The BFF bridges the gap between the stateless nature of OIDC and the stateful needs of a web application. It maps the browser's session cookie to the corresponding OIDC tokens stored on the server. If the cookie is valid, the user is considered authenticated.

#### Request Proxying
The BFF acts as a **Reverse Proxy** for API calls. When the frontend needs data from a downstream API:
1.  The frontend calls a local endpoint on the BFF (e.g., `/api/data`).
2.  The BFF intercepts this call, validates the session cookie, and retrieves the stored Access Token.
3.  The BFF attaches the token to the `Authorization: Bearer <token>` header.
4.  The BFF forwards the request to the real API server, receives the response, and streams it back to the frontend.

---

### 3. Security Benefits vs. Pure SPA

Using a BFF provides several layers of protection that a pure client-side SPA cannot:

*   **Reduced token exposure:** A BFF keeps access tokens out of browser application storage. An `HttpOnly` session cookie cannot be read by JavaScript, but injected scripts can still make requests as the user; prevent XSS and keep CSRF protection enabled.
*   **Reduced Attack Surface:** The frontend only knows about the BFF. Downstream API URLs, client secrets, and internal infrastructure remain hidden from the public internet.
*   **Simplified Client Logic:** The Angular/React code doesn't need complex OIDC libraries or token-refresh logic. It simply makes standard HTTP calls to its own backend, and the "magic" of authentication happens via cookies.
*   **Strict CORS Policy:** Since the frontend and BFF usually share the same origin, you can enforce very strict Cross-Origin Resource Sharing (CORS) and Content Security Policy (CSP) rules, further hardening the application.

### Summary of Differences

| Feature | Pure Client-Side SPA | BFF Model |
| :--- | :--- | :--- |
| **Token Location** | Browser (Storage/Memory) | Server-Side (BFF) |
| **Session Mechanism** | Bearer Token (JWT) | Secure HTTP-Only Cookie |
| **Vulnerability to XSS** | High (Token theft) | Low (Tokens are unreachable) |
| **Complexity** | High (Client-side OIDC) | Low (Standard HTTP/Cookies) |
| **Proxying** | Direct to APIs | Indirect via BFF |

---

### 4. Implementation Details (Ktor BFF Library `kbff`)

The `kbff` project provides a Kotlin-idiomatic implementation of the BFF pattern for Ktor applications.

#### 4.1. Configuration DSL (`KbffConfiguration.kt`)
The library uses a type-safe DSL for configuration.

- **`OidcConfiguration`**: Defines the connection to the Identity Provider (Authority URL, Client ID, Client Secret, and Scopes).
- **`ProxyConfiguration`**: Defines which local paths (e.g., `/api/*`) should be proxied to which remote URLs.
- **`KbffConfiguration`**: The main configuration class providing the DSL entry points (`oidc { ... }` and `proxy { ... }`).

#### 4.2. Session Management
To maintain the security boundary, the library handles sessions server-side.

- **`KbffSession`**: A serializable data class that stores the session ID and any associated user data (claims, tokens). This object **never leaves the server**.
- **`KbffSessionStorage`**: An interface for persisting sessions, returning Arrow `Either` for functional error handling.
- **`InMemoryKbffSessionStorage`**: A process-local implementation for development and tests. Production may use it only with `allowSingleInstanceProduction = true`, revocation tracking enabled, in-memory login transactions, and exactly one application process. It loses sessions on restart and does not support overlapping deployments or multiple processes.

---

### 5. Usage Examples

Below are examples of how to integrate and configure the `kbff` library in a Ktor application.

#### 5.1. Configure Session Storage

In your Ktor `Application.module`, install the `Sessions` plugin using the `kbff` models and storage:

```kotlin
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import io.ktor.server.sessions.*

val kbffSessionStorage = InMemoryKbffSessionStorage()

fun Application.module() {
    install(Sessions) {
        cookie<KbffSession>("__Host-BFF_SESSION", kbffSessionStorage) {
            cookie.path = "/"
            cookie.httpOnly = true
            cookie.secure = true
            cookie.maxAgeInSeconds = 0 // Session-scoped cookie
            cookie.extensions["SameSite"] = "Lax"
        }
    }
}
```

Pass the same `kbffSessionStorage` instance to `kbffAuthRoutes`, using its `sessionStorage` argument. The browser cookie then contains an opaque session identifier, while tokens and claims stay in the server-side store. KBFF rejects value-based session providers. The `__Host-` cookie settings shown are for production; use a non-prefixed name and `Secure=false` only for local HTTP development.

For exactly one production process, use the built-in in-memory storage and coordinator only with the explicit `allowSingleInstanceProduction = true` option on `kbffAuthRoutes`. Keep session revocation tracking enabled and do not overlap application processes. For multi-process production, provide shared storage and a host-supplied linearizable login coordinator. See the [production checklist](KBFF-USER-DOCS.md#production-deployment-checklist).

#### 5.2. Using the Configuration DSL

The `kbff` configuration uses a DSL to build the configuration object safely.

```kotlin
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration

fun Application.configureBff() {
    val bffConfig = KbffConfiguration().apply {
        oidc {
            authority = "https://ids.example.com"
            clientId = "kbff-client"
            clientSecret = System.getenv("OIDC_CLIENT_SECRET") ?: error("Set OIDC_CLIENT_SECRET")
            scopes = listOf("openid", "profile", "email")
        }
        proxy {
            endpoint("/api/data", "https://api.example.com/data")
        }
    }
    
    // Use bffConfig in your routes or plugins
}
```

#### 5.3. Accessing Session Data in Routes

Use the built-in `GET /bff/user` endpoint to return the configured, browser-visible claims and the current CSRF token. Use the `kbffOidc` authentication provider to protect other Ktor routes. Do not expose the `KbffSession`, tokens, or unfiltered claims in a custom route. See the [endpoint response shapes](KBFF-USER-DOCS.md#7-browser-endpoints-and-response-shapes).

---

### 6. OIDC Service (`OidcService.kt`)

The `OidcService` is a core component of the `kbff` library that encapsulates the logic for OIDC Authorization Code Flow with PKCE (Proof Key for Code Exchange). It handles state generation, URL construction for the Identity Provider (IdP), and token exchange/refresh operations.

#### 6.1. Use the managed login flow

Register `kbffAuthRoutes` and use `GET /bff/login` to start login. The provider returns to the configured callback, `/signin-oidc` by default. KBFF stores state, nonce, and the PKCE verifier in a separate one-time server-side login transaction. The callback consumes that transaction, exchanges the code, validates the ID token and nonce, and creates the authenticated server-side session.

Do not implement a second callback or store login parameters in a browser-visible cookie or the authenticated session. See the [request flow](KBFF-USER-DOCS.md#1-how-the-request-flow-works) and [session storage requirements](KBFF-USER-DOCS.md#session-storage-requirements).

---

### 7. Management Endpoints (`KbffAuthRoutes.kt`)

The `kbff` library provides a set of standard management endpoints to handle common BFF tasks like login, logout, and retrieving user information. These are integrated into your Ktor application using the `kbffAuthRoutes()` extension.

#### 7.1. Login Endpoint (`/bff/login`)
Initiates the OIDC Authorization Code Flow.
- **Support for Return URLs**: Accepts an optional `returnUrl` query parameter. KBFF stores the safe return path in the one-time server-side login transaction and uses it after a successful login.
- **Example**: `GET /bff/login?returnUrl=/dashboard`

#### 7.2. Callback Endpoint (`/signin-oidc` by default)
The provider redirects the browser to the absolute URI configured by `redirectUri`. The default path is `/signin-oidc`, not `/bff/callback`. KBFF consumes the one-time login transaction, validates the callback and ID token, then redirects to a safe stored return path or `/`.

#### 7.3. User Endpoint (`/bff/user`)
Returns the claims allowed by `security.exposedClaims` and the session's CSRF token. It returns `401 Unauthorized` without a valid session. The response is not a full or unfiltered set of provider claims.
- **Example response shape**:
  ```json
  {
    "claims": [
      { "type": "sub", "value": "user-123", "valueType": null }
    ],
    "csrfToken": "a-session-specific-value"
  }
  ```

#### 7.4. Logout Endpoint (`/bff/logout`)
Only `POST` is supported. Include the current session CSRF token in the configured CSRF header. Do not put the token in the URL. The route clears the local session and, if configured, redirects to the provider's logout endpoint. It does not call the provider's token-revocation endpoint.
- **Session Invalidation**: Clears the configured session cookie and invalidates server-side session data.
- **Browser Navigation**: Send `Accept: application/json` to receive a JSON object with a `redirectUrl` field instead of an HTTP redirect. The frontend can navigate to that URL after the POST completes. If the provider has no logout endpoint, the URL is `/` and only the local session is cleared.
- **Cache and URL Handling**: Logout responses use `Cache-Control: no-store`. The provider URL may contain an ID-token hint. Do not log or store it.
- **Provider Errors**: If KBFF cannot prepare the provider logout URL, it clears the local session before returning an error. A CSRF failure does not clear the session.

---

### 8. Reverse Proxy and Token Injection (`KbffProxyRoutes.kt`)

The `kbff` library automatically handles request proxying to downstream APIs, ensuring that sensitive tokens are never exposed to the frontend.

#### 8.1. Automatic Request Forwarding
When you call `kbffProxyRoutes()`, the library sets up routes for each endpoint defined in the `proxy { ... }` configuration.

- **Path Mapping**: A local path like `/api/poc` can be mapped to a remote URL like `https://api.example.com/poc`.
- **Sub-path Handling**: Accepted path segments following the prefix are appended to the target URL (e.g., `/api/poc/users` -> `https://api.example.com/poc/users`).
- **Query Parameters**: Caller query values are forwarded unless a caller key collides with a query key in the configured target URL; such collisions are rejected.
- **Safe Methods**: `GET` and `HEAD` are allowed by default; `OPTIONS` requires an explicit `safeMethods` entry. Set `safeMethods = emptySet()` to disable `GET` and `HEAD`. A custom set replaces the defaults, so include both methods when enabling another safe method and keeping them enabled. These methods do not require the CSRF header, so use them only when downstream operations do not change state. Production OIDC and proxy endpoints must use HTTPS. Serialized endpoint configurations that omit `safeMethods` now allow `GET` and `HEAD`; explicit method sets are unchanged.

#### 8.2. Token Injection
For every proxied request, the BFF:
1.  Retrieves the current user's **Access Token** from the server-side session.
2.  Injects the `Authorization: Bearer <token>` header into the outgoing request to the downstream API.

#### 8.3. Automatic Token Refresh
To ensure a seamless user experience, the proxy logic includes built-in token lifecycle management:
- **Expiration Check**: Before forwarding a request, the BFF checks if the Access Token is expired or near expiration (within a 10-second buffer).
- **Silent Refresh**: If the token is expiring, the BFF uses the stored **Refresh Token** to obtain a new set of tokens from the IdP.
- **Session Update**: KBFF validates a replacement ID token before saving refreshed identity data. If the provider omits a replacement refresh token, KBFF keeps the current one. A refresh failure clears the local session and stops the proxied request.

#### 8.4. Response Handling
The proxy streams unencoded response bodies in bounded chunks and limits each response to 25 MiB by default. HTML, XHTML, SVG, and other untrusted or unknown content types are isolated or served as downloads. An unknown-length response that exceeds the limit after streaming starts can be truncated. See [proxy response handling](KBFF-USER-DOCS.md#proxy-response-and-request-handling).

---

### 9. Implementation Details

#### 9.1. `KbffSession` Data Model
`KbffSession` contains server-side tokens, expiry and session timestamps, CSRF state, and claim lists. The browser receives only the opaque session cookie and the claims explicitly returned by `/bff/user`. Login state, nonce, PKCE verifier, and return path are held in a separate one-time login transaction, not in the browser's session cookie.

#### 9.2. ID Token Parsing in `OidcService`
KBFF validates the ID-token signature, expiry, issuer, audience, authorized party, not-before time, and login nonce. It does not treat Base64 decoding as validation. See [OIDC and token behavior](KBFF-USER-DOCS.md#oidc-and-tokens).

