### Security Remediation Plan 6

Derived from: the security review completed in this session
Last updated: `2026-12-28`
Status: Closed

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [x] Use this plan to address all findings from Security Review 6.
- [x] Work in the order below: High, Medium, then lower-priority hardening.
- [x] Check off a task only after its implementation and verification are complete.
- [x] Keep all existing security controls and test them as changes are made.
- [x] Write failing regression tests first for each vulnerability before applying the fix.

### Execution Order & Milestones

- [x] Milestone 1 (High): Workstreams 1–8 complete and verified.
- [x] Milestone 2 (Medium): Workstreams 9–19 complete and verified.
- [x] Milestone 3 (Hardening): Workstream 20 complete and verified.
- [x] Milestone 4 (Release Gate): all findings have evidence and are ready for release.

Dependencies:

- [x] Coordinate Workstreams 4, 5, and 6 so session refresh claims, revocation tombstones, and login-binding cleanup share one consistent lifecycle.
- [x] Coordinate Workstream 8 and Workstream 10 so route startup validates and snapshots configuration and session storage together.
- [x] Coordinate Workstream 2, Workstream 3, and Workstream 15 so proxy path validation, redirect rewriting, and header filtering are tested together.
- [x] Coordinate Workstream 13, Workstream 14, and Workstream 20 so `README.md` reflects the final OIDC and proxy behavior.

### Workstream 1: Open Redirect via Encoded Slashes in `normalizeReturnUrl` (High — H-1)

#### Objective
- [x] Prevent open redirects and query-parameter corruption caused by percent-decoding in `normalizeReturnUrl`.

#### Affected files
- [x] `presentation/route/KbffRouteHelpers.kt`, `presentation/route/KbffAuthRoutes.kt`, and `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [x] `KbffAuthRoutesTest.kt`, `KbffOidcAuthenticationProviderTest.kt`, and route helper tests.

#### Implementation steps
- [x] Stop passing decoded `uri.path` and `uri.query` into `URI(null, null, ...)` in `normalizeReturnUrl`; preserve `uri.rawPath` and `uri.rawQuery` after validating both raw and decoded values.
- [x] Reject any `returnUrl` that contains backslashes (`\`), control characters, `%2f`/`%2F`, `%5c`/`%5C`, or a decoded path that starts with `//` or `/\`.
- [x] Normalize dot segments, trailing slashes, and matrix parameters in `isCallbackUrl`, and reject redirects to `loginPath` or `logoutPath`.

#### Test updates
- [x] Add unit and integration tests for `/%2Fevil.com`, `/%2f/evil.com`, `/%2F@evil.com`, `/%5Cevil.com`, and `/signin-oidc/`, and confirm each normalizes to `"/"`.
- [x] Confirm encoded query characters such as `/app?next=a%26admin=true` stay intact after normalization.

#### Done criteria
- [x] Encoded-slash, backslash, and callback-variant `returnUrl` inputs always normalize to `"/"`, and valid relative paths preserve raw query encoding.

### Workstream 2: Open Redirect in Root Proxy `Location` Rewriting (High — H-2)

#### Objective
- [x] Prevent scheme-relative open redirects when a proxy endpoint is mounted at `"/"`.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `domain/model/KbffConfiguration.kt`, and proxy route tests.

#### Implementation steps
- [x] Compute `bffPrefix` in `sanitizeUpstreamLocation` as `""` when `endpoint.path.trim('/')` is empty, and `"/<trimmed>"` otherwise.
- [x] Normalize the rewritten `Location` path so it always starts with a single `/` and explicitly reject or strip any result starting with `"//"`.
- [x] Validate `ProxyEndpoint.path` in `KbffConfiguration.validate()` to reject invalid path syntax.

#### Test updates
- [x] Add a test with a proxy endpoint at `"/"` where the upstream returns `302 Location: https://upstream/evil.com`, and confirm the rewritten `Location` is `"/evil.com"` and never `"//evil.com"`.
- [x] Add configuration tests for invalid `ProxyEndpoint.path` values.

#### Done criteria
- [x] Upstream redirects on root-mounted proxy endpoints never produce scheme-relative `Location` headers.

### Workstream 3: Proxy Base-Path Traversal via Matrix Parameters (High — H-3)

#### Objective
- [x] Block matrix-parameter traversal segments (`..;`, `.;`) from escaping the configured upstream base path.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `KbffProxyRoutesTest.kt`, and `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Reject `';'` (or any segment with a matrix parameter whose prefix is `"."`, `".."`, or empty) in `isSafeProxyPathSegment` and `isSafeRedirectPath`.
- [x] Verify that the final normalized upstream URI path stays strictly within the configured `endpointUri` base path.

#### Test updates
- [x] Send `/api/..;/admin`, `/api/%2e%2e%3b/admin`, and `/api/.;/admin`, and confirm `400 Bad Request` with zero upstream calls.
- [x] Test upstream `Location: /api/v1/..;/admin` and confirm the `Location` header is stripped.

#### Done criteria
- [x] Matrix-parameter traversal attempts cannot escape the upstream base path in requests or rewritten redirects.

### Workstream 4: Coordinated Token Refresh & Concurrency Safety (High — H-4)

#### Objective
- [x] Stop post-logout authenticated upstream execution, stale-write refresh-token corruption, and absolute-timeout bypass during proxy token refresh.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `presentation/route/KbffRouteHelpers.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [x] `domain/repository/KbffSessionStorage.kt`, `data/repository/InMemoryKbffSessionStorage.kt`, and proxy/auth concurrency tests.

#### Implementation steps
- [x] Wire `kbffProxyRoutes` to `KbffRefreshSessionStorage` (`readRefreshSnapshot`, `claimRefresh`, `commitRefresh`, `invalidateRefresh`).
- [x] Commit refreshed tokens to authoritative storage before calling `executeProxyRequest()`; abort with `401` if `commitRefresh` fails (for example, after logout).
- [x] Remove unversioned `call.sessions.set(session.copy(lastAccessedAt = now))` overwrites on read paths (`requireAuthenticatedSession`, `onAuthenticate`, `ensureValidSession`) so slow concurrent requests cannot overwrite rotated tokens.
- [x] Check `!cachedRefreshed.isExpired(lockNow)` before reusing any cached refresh result and invalidate `SessionRefreshCoordinator` entries on logout.

#### Test updates
- [x] Suspend `oidcService.refreshTokens`, complete `POST /bff/logout` (`200 OK`), resume refresh, and confirm both the refreshing and queued proxy calls send zero requests upstream.
- [x] Overlap a slow `GET /bff/user` or non-refreshing proxy request with a concurrent refresh (`R1 -> R2`), and confirm storage retains `R2` after the slow request finishes.
- [x] Verify that a cached refresh result past `ABSOLUTE_TIMEOUT_MILLIS` is rejected.

#### Done criteria
- [x] Logout immediately blocks in-flight and queued proxy refreshes from calling upstream APIs, and concurrent read requests cannot overwrite rotated tokens.

### Workstream 5: Revocation Tombstone Overflow Lockout (High — H-5)

#### Objective
- [x] Prevent revocation tombstone overflow from triggering a self-sustaining 8-hour global login outage.

#### Affected files
- [x] `data/repository/InMemoryKbffSessionStorage.kt`, `presentation/route/KbffAuthRoutes.kt`, and storage/auth tests.

#### Implementation steps
- [x] Record revocation tombstones only when `sessions.remove(id)` removes an existing session record; do not store tombstones for unknown session IDs.
- [x] Stop extending `rejectUnknownWritesUntil` when additional revocations occur during an overflow window.
- [x] Decouple tombstone retention and capacity from `maxSessions`, and bound tombstone retention to the in-flight request window rather than the full 8-hour session lifetime.
- [x] In `POST /bff/logout`, call `storage.invalidate(currentSessionId)` only when a real server-side session or claimed snapshot exists.
- [x] Bound `LoginBindingCoordinator.revokeParent()` overflow handling so it cannot cause an indefinite global re-login lockout.

#### Test updates
- [x] Call `invalidate("nonexistent-$i")` more than `maxSessions` times and confirm new `write()` calls still succeed.
- [x] Run more than `maxSessions` real create-and-invalidate cycles and confirm memory stays bounded without an indefinite global login outage.

#### Done criteria
- [x] Forged or high-churn logouts cannot lock out new logins across the application.

### Workstream 6: Reverse-Proxy Login DoS & `LoginBindingCoordinator` Hardening (High — H-6)

#### Objective
- [x] Prevent a single client from locking out all logins behind a reverse proxy and eliminate `LoginBindingCoordinator` resource leaks and partial revocations.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `domain/model/KbffConfiguration.kt`, and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Make the login admission rate-limit key configurable (or use `call.request.origin.remoteHost` when trusted forwarded headers are enabled) instead of hardcoding `call.request.local.remoteHost`.
- [x] In `LoginBindingCoordinator.revokeBrowser(browserId)`, revoke only entries already present in `browsers`; do not allocate new 8h5m entries for unknown client-supplied IDs.
- [x] In `GET /bff/login`, reuse `existingBrowserId` only if it is already tracked in `browsers` (or server-signed).
- [x] Change `LoginBindingCoordinator.revoke(bindingId)` to return all `entry.sessionIds` (`Set<String>`) instead of `lastOrNull()`.
- [x] Call `loginBindingCoordinator.remove(bindingId)` on every `/signin-oidc` failure path after `consume()`.
- [x] On `/signin-oidc` re-login, also look up and invalidate any active claimed refresh session via `KbffRefreshSessionStorage`.

#### Test updates
- [x] Test `GET /bff/login` with distinct `X-Forwarded-For` addresses under `XForwardedHeaders` and confirm one client cannot exhaust another client's quota.
- [x] Call `revokeBrowser` with `10,001` unknown IDs and confirm logins continue to succeed.
- [x] Test `revoke(bindingId)` when a `BrowserEntry` holds multiple committed sessions and confirm all sessions are invalidated.
- [x] Trigger `/signin-oidc` token-exchange failures and confirm `bindings` returns to size `0`, and test re-login while a prior session is refresh-claimed.

#### Done criteria
- [x] Reverse-proxy clients are isolated for login admission, unknown browser IDs cannot exhaust memory, and all login-binding failure and revocation paths clean up completely.

### Workstream 7: `Cache-Control: no-store` on Auth Endpoints (High — H-7)

#### Objective
- [x] Prevent shared caches and browsers from storing responses from cookie-issuing auth endpoints and `401` user-info responses.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Set `Cache-Control: no-store` and `Pragma: no-cache` at the start of `GET /bff/login` and `GET /signin-oidc` (covering all success and error paths).
- [x] Set `Cache-Control: no-store` before `requireAuthenticatedSession()` on `GET /bff/user` so unauthenticated `401` responses are also non-cacheable.

#### Test updates
- [x] Assert `Cache-Control` includes `no-store` on success and error responses from `/bff/login`, `/signin-oidc`, `/bff/logout`, and `/bff/user`.

#### Done criteria
- [x] Every response from all BFF auth endpoints carries `Cache-Control: no-store`.

### Workstream 8: Production Session-Cookie & Storage Consistency Enforcement (High — H-8)

#### Objective
- [x] Fail fast at startup when production session cookies lack required security flags or when routes and Ktor `Sessions` use different storage instances.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`, and auth/configuration tests.

#### Implementation steps
- [x] At route and provider registration, inspect `SessionProvidersKey` to verify `SessionTrackerById` is configured and its `storage === sessionStorage`.
- [x] When `configuration.isProduction` is `true`, verify `SessionTransportCookie` enforces `httpOnly = true`, `secure = true`, `SameSite` in `{"Lax", "Strict"}`, `path = "/"`, `domain = null`, and a `__Host-` cookie name prefix.
- [x] Throw `IllegalStateException` immediately when any required attribute or storage match is missing.

#### Test updates
- [x] Add startup tests for production mode that reject cookies missing `Secure`, `HttpOnly`, `SameSite`, `Path=/`, `domain == null`, or `__Host-`.
- [x] Add a startup test that rejects mismatched `SessionStorage` instances before serving `/bff/login`.

#### Done criteria
- [x] Insecure production cookie setups and mismatched session storage configurations fail fast at startup.

### Workstream 9: Default `id_token_hint` Exposure on Logout (Medium — M-1)

#### Objective
- [x] Keep raw signed ID tokens out of browser JavaScript responses and logout URLs by default.

#### Affected files
- [x] `domain/model/KbffConfiguration.kt`, `domain/service/OidcService.kt`, `presentation/route/KbffAuthRoutes.kt`, `README.md`, and tests.

#### Implementation steps
- [x] Change the default of `OidcConfiguration.includeIdTokenHintInLogout` from `true` to `false` so logout URLs send `client_id` and `post_logout_redirect_uri` by default.
- [x] Document the token-exposure trade-off for opting into `includeIdTokenHintInLogout = true`.

#### Test updates
- [x] Assert `OidcConfiguration().includeIdTokenHintInLogout == false`.
- [x] Confirm default logout URLs include `client_id` and omit `id_token_hint`, while explicit opt-in still includes `id_token_hint`.

#### Done criteria
- [x] Default logout responses never expose raw ID tokens to browser JavaScript or URLs.

### Workstream 10: Immutable Configuration Snapshots Across Routes & Security Helpers (Medium — M-2)

#### Objective
- [x] Prevent post-registration mutations of `KbffConfiguration` from weakening active routes or security plugins.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffProxyRoutes.kt`, `presentation/auth/KbffSecurity.kt`, `domain/model/KbffConfiguration.kt`, and tests.

#### Implementation steps
- [x] Call `configuration.snapshot().apply { validate() }` at the entry of `kbffAuthRoutes`, `kbffProxyRoutes`, `installKbffSecurityHeaders`, and `installKbffCsrfProtection`.
- [x] Read only the immutable snapshot inside request handlers and interceptors.

#### Test updates
- [x] Mutate `KbffConfiguration` (such as `environment(false)` or `enableCsrf = false`) after registering routes and plugins, and confirm active endpoints still enforce the original validated snapshot.

#### Done criteria
- [x] Runtime mutation of `KbffConfiguration` cannot alter active auth, proxy, or security middleware behavior.

### Workstream 11: RFC 9207 `iss` Validation & Error-Callback Cleanup (Medium — M-3)

#### Objective
- [x] Prevent OAuth mix-up attacks via RFC 9207 `iss` checks and clean up login transactions on IdP error callbacks.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `domain/service/OidcService.kt`, and auth callback tests.

#### Implementation steps
- [x] When discovery metadata sets `supportsAuthorizationResponseIssuerParam() == true` (or whenever `iss` is present on `/signin-oidc`), verify `call.parameters["iss"] == metadata.issuer.toString()` before token exchange.
- [x] When `/signin-oidc` receives an `error` parameter with a valid bound `state`, consume the login transaction, clear `KBFF_LOGIN_BINDING`, and remove `bindingId` from `loginBindingCoordinator`.

#### Test updates
- [x] Add callback tests for missing and mismatched `iss` when the provider advertises RFC 9207 support, and confirm rejection before token exchange.
- [x] Send `?error=access_denied&state=...` with a valid login binding cookie and confirm the transaction is consumed and cannot be replayed.

#### Done criteria
- [x] Callback issuer validation enforces RFC 9207 when advertised, and error callbacks do not leave live login transactions behind.

### Workstream 12: ID-Token `at_hash` Validation (Medium — M-4)

#### Objective
- [x] Verify cryptographic binding between `access_token` and `id_token` when the provider includes `at_hash`.

#### Affected files
- [x] `domain/service/OidcService.kt` and `OidcServiceIdTokenValidationTest.kt`.

#### Implementation steps
- [x] When the validated ID-token claims contain a non-null `at_hash`, compute the expected hash using Nimbus `AccessTokenHash.compute` with the response `access_token` and ID-token JWS algorithm, and reject mismatches with a validation error.

#### Test updates
- [x] Add tests confirming a mismatched `at_hash` fails validation, while a matching `at_hash` or an absent `at_hash` succeeds.

#### Done criteria
- [x] Any ID token carrying an `at_hash` claim is cryptographically bound to the issued `access_token`.

### Workstream 13: Strict Access-Token `expires_in` Handling (Medium — M-5)

#### Objective
- [x] Reject missing or invalid `expires_in` values and prevent `Long` overflow on extreme lifetimes.

#### Affected files
- [x] `domain/service/OidcService.kt` and `OidcServiceTest.kt`.

#### Implementation steps
- [x] Require a positive `expires_in` in `mapJsonToSession` and return `InvalidTokenResponseError` when `expires_in` is missing, zero, or negative instead of defaulting to `3600L`.
- [x] Cap or safely compute `expiresAt` without `Long` overflow (for example, saturate or reject values exceeding `KbffSession.ABSOLUTE_TIMEOUT_MILLIS`).

#### Test updates
- [x] Add tests for omitted `expires_in`, `expires_in = 0`, `expires_in = -10`, and `expires_in = Long.MAX_VALUE`.

#### Done criteria
- [x] Invalid or overflowing `expires_in` values never create fabricated or wrapped session expiry timestamps.

### Workstream 14: Malformed Provider Response & Network Error Containment (Medium — M-6)

#### Objective
- [x] Prevent uncaught runtime exceptions in `OidcService` when provider metadata, token JSON, or network calls fail unexpectedly.

#### Affected files
- [x] `domain/service/OidcService.kt` and `OidcServiceTest.kt`.

#### Implementation steps
- [x] Explicitly require non-null `authorizationEndpointURI`, `tokenEndpointURI`, and `jwkSetURI` in `validateProviderMetadata`.
- [x] Replace unsafe `.jsonPrimitive` accesses on optional token fields (`id_token`, `refresh_token`, `expires_in`) with safe `(json[key] as? JsonPrimitive)?.contentOrNull` checks.
- [x] Catch non-cancellation `Exception` (including `UnresolvedAddressException`) in `sendTokenRequest` and return a typed `KbffError`.

#### Test updates
- [x] Test discovery metadata missing `token_endpoint` or `authorization_endpoint`.
- [x] Test token responses with non-primitive fields such as `"id_token": {}` and mock clients throwing `UnresolvedAddressException`.

#### Done criteria
- [x] Malformed provider payloads and DNS/socket runtime exceptions return controlled `KbffError` values instead of escaping as unhandled `500` errors.

### Workstream 15: Proxy Request & Response Header Hardening (Medium — M-7)

#### Objective
- [x] Eliminate header-confusion, decompression-bomb, credential-prompt, and cache/redirect ambiguity gaps in the proxy.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `KbffProxyRoutesTest.kt`, and `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Remove raw `Content-Type` copying from the request-header loop when `ByteArrayContent` supplies a single validated `ContentType`, and reject multiple or unparseable incoming `Content-Type` headers with `400 Bad Request`.
- [x] Remove `Content-Encoding` from default `PROXY_REQUEST_HEADERS` (or require explicit opt-in) to prevent compressed request decompression bombs.
- [x] Strip or strictly sanitize upstream `WWW-Authenticate` and `Expires` response headers.
- [x] Drop or reject upstream responses containing multiple `Location` headers.
- [x] Drop request bodies on `OPTIONS` requests just like `GET` and `HEAD`.

#### Test updates
- [x] Send duplicate and malformed `Content-Type` headers and `Content-Encoding: gzip`, and verify expected rejection or stripping.
- [x] Return upstream `WWW-Authenticate: Basic realm="x"`, `Expires`, and multiple `Location` headers, and verify none leak unsafely to the browser.
- [x] Verify `OPTIONS` requests do not forward request bodies when `OPTIONS` is enabled.

#### Done criteria
- [x] Proxied requests and responses enforce strict single-value `Content-Type`, block client `Content-Encoding` bombs, and strip unsafe upstream `WWW-Authenticate`, `Expires`, and duplicate `Location` headers.

### Workstream 16: Security Headers, HSTS & CSRF Plugin Ordering (Medium — M-8)

#### Objective
- [x] Ensure security headers apply to all responses (including early-terminated errors) and prevent silent CSRF/HSTS misconfiguration from plugin ordering.

#### Affected files
- [x] `presentation/auth/KbffSecurity.kt` and security middleware tests.

#### Implementation steps
- [x] Register security headers directly on `sendPipeline.intercept(ApplicationSendPipeline.Before)` (or `ApplicationCallPipeline.Setup`) so responses terminated in `Plugins` still receive headers.
- [x] Check for an existing `frame-ancestors` directive before appending a second `Content-Security-Policy` header.
- [x] Validate at `installKbffCsrfProtection` registration time that `Sessions` is installed (or run CSRF checks in a phase after `Sessions`).
- [x] Document and support `ForwardedHeaders`/`XForwardedHeaders` so HSTS works behind TLS-terminating reverse proxies.

#### Test updates
- [x] Install `installKbffCsrfProtection` before `installKbffSecurityHeaders` and confirm `403` CSRF rejections include `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- [x] Confirm normal responses emit one `Content-Security-Policy` header without redundant duplicates.
- [x] Confirm misordered `installKbffCsrfProtection` before `install(Sessions)` fails cleanly or runs after `Sessions` without breaking authenticated requests.

#### Done criteria
- [x] Security headers protect early-terminated error responses, CSP is not duplicated, and plugin ordering cannot break CSRF or HSTS silently.

### Workstream 17: Per-Session Proxy Concurrency Isolation (Medium — M-9)

#### Objective
- [x] Prevent one authenticated user from exhausting the global proxy concurrency semaphore for all other users.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `domain/model/KbffConfiguration.kt`, and proxy concurrency tests.

#### Implementation steps
- [x] Add a configurable per-session (or per-user) concurrency limit alongside the global proxy semaphore.
- [x] Acquire proxy permits after `ensureValidSession()` (or isolate refresh concurrency from active API proxying) so slow IdP refreshes do not starve active proxy calls.

#### Test updates
- [x] Saturate User A's per-session concurrency quota on a slow upstream endpoint and confirm User B's proxy requests continue returning `200 OK`.

#### Done criteria
- [x] One user's slow proxied requests cannot deny proxy service to other active sessions.

### Workstream 18: Instance-Scoped JWKS Executors & Single-Flight Refresh (Medium — M-10)

#### Objective
- [x] Prevent cross-instance thread-pool starvation and pre-fetch JWKS rate-limit exhaustion during key rotation.

#### Affected files
- [x] `domain/service/OidcService.kt` and `OidcServiceIdTokenValidationTest.kt`.

#### Implementation steps
- [x] Replace process-wide static `JWKS_VALIDATION_EXECUTOR` and `JWKS_REQUEST_EXECUTOR` with instance-scoped executors closed in `OidcService.close()`, with configurable sizing.
- [x] Coalesce concurrent JWKS refreshes (single-flight) and avoid consuming the refresh rate-limit slot before a fetch succeeds.

#### Test updates
- [x] Run >36 simultaneous ID-token validations during a simulated key rotation with a 500ms JWKS delay and confirm no `RejectedExecutionException` or false lockout occurs.

#### Done criteria
- [x] JWKS validation and key-rotation bursts remain isolated per `OidcService` instance and coalesce cleanly under load.

### Workstream 19: Expired-Session Logout Cleanup & Safer `refreshTokens` API (Medium — M-11)

#### Objective
- [x] Allow clean cookie teardown on expired-session logout without reintroducing logout CSRF, and remove the unsafe `session = null` default on `OidcService.refreshTokens`.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `domain/service/OidcService.kt`, `KbffAuthRoutesTest.kt`, and `OidcServiceTest.kt`.

#### Implementation steps
- [x] Define safe handling for `POST /bff/logout` when the server-side session is already expired or absent (for example, require same-origin `Sec-Fetch-Site` or a custom header to clear stale cookies while still rejecting cross-site logout attempts).
- [x] Require a non-null `KbffSession` on the public `OidcService.refreshTokens` method, and make any sessionless refresh overload internal or explicitly named.

#### Test updates
- [x] Test `POST /bff/logout` after session expiration and confirm stale BFF cookies are cleared while forged cross-origin requests are still rejected.
- [x] Confirm callers of `OidcService.refreshTokens` must supply a `KbffSession`.

#### Done criteria
- [x] Expired sessions can log out cleanly without cross-site logout CSRF, and `refreshTokens` cannot be called without session validation by accident.

### Workstream 20: Lower-Priority Hardening (Low — L-1 to L-6)

#### Objective
- [x] Clean up residual session artifacts, clock-skew fragility, Host-port reflection, token entropy, configuration validation gaps, dependency bloat, and documentation drift.

#### Affected files
- [x] `domain/service/OidcService.kt` and `presentation/route/KbffAuthRoutes.kt` (L-1, L-4, L-5).
- [x] `domain/model/KbffSession.kt` and `data/repository/InMemoryKbffSessionStorage.kt` (L-2).
- [x] `presentation/auth/KbffOidcAuthenticationProvider.kt` (L-3, L-4).
- [x] `domain/model/KbffConfiguration.kt` (L-5).
- [x] `build.gradle.kts`, `gradle/libs.versions.toml`, and `README.md` (L-6).

#### Implementation steps
- [x] (L-1) Clear `codeVerifier`, `state`, and `returnUrl` (`null`) when constructing `finalSession` after `/signin-oidc`.
- [x] (L-2) Use a monotonic clock or a small bounded clock-skew tolerance for idle and absolute session checks so minor backward NTP steps do not invalidate all active sessions.
- [x] (L-3) Stop substituting untrusted `Host`-header ports into absolute `loginPath` URLs in `KbffOidcAuthenticationProvider.resolveLoginPath()`.
- [x] (L-4) Generate `rotatedTransportId` and `browserId` with 256-bit `SecureRandom` (Base64URL), and add `Cache-Control: no-store` on `KbffOidcAuthenticationProvider` `403` responses.
- [x] (L-5) Extend `KbffConfiguration.validate()` to check `"openid"` in `oidc.scopes`, reject query strings on `oidc.authority`, validate `security.csrfHeaderName`, and validate `ProxyEndpoint.path`; normalize IPv6 brackets (`"[::1]"`) in `isLoopbackHost()`; document or control proxy selection on JWKS `url.openConnection()`.
- [x] (L-6) Remove unused `koin-ktor`, move `ktor-server-netty` and `logback` to `testImplementation` (use `slf4j-api` in `implementation`), and update `README.md` so documented status codes, expiry behavior, and error JSON fields (`details`) match the implementation.

#### Test updates
- [x] (L-1) Assert `finalSession.codeVerifier == null && finalSession.state == null && finalSession.returnUrl == null` after `/signin-oidc`.
- [x] (L-2) Test backward clock steps of 50ms (tolerated) vs. 60 seconds (rejected).
- [x] (L-3) Test `Host: app.example.com:9999` with `loginPath = "https://app.example.com/bff/login"` and confirm port `9999` is not reflected.
- [x] (L-4) Assert 256-bit random token format for transport/browser IDs and `Cache-Control: no-store` on provider `403` responses.
- [x] (L-5) Add validation tests in `KbffConfigurationSecurityTest` and an IPv6 loopback (`http://[::1]:8080`) test in `OidcServiceTest`.
- [x] (L-6) Inspect `./gradlew dependencies` to verify published runtime dependencies exclude Netty, Logback, and Koin, and review `README.md` against actual responses.

#### Done criteria
- [x] All six low-severity items (L-1 through L-6) are implemented, tested, and verified in build and documentation checks.

### Release Gate Checklist

- [x] Workstreams 1–20 are complete, with implementation and verification evidence for every finding.
- [x] Full `./gradlew test` suite passes with new regression tests covering H-1 through H-8, M-1 through M-11, and L-1 through L-6.
- [x] Published library dependency graph (`./gradlew dependencies`) excludes unused server/DI/logging runtime dependencies.
- [x] Production deployment checks verify `__Host-` session cookies, reverse-proxy `XForwardedHeaders`/HSTS behavior, and non-cacheable auth responses.
- [x] Existing controls remain effective: PKCE `S256`, PAR, `RS256`-pinned JWKS validation, active-content sandboxing, and constant-time token checks.
- [x] Any accepted risks, configuration prerequisites, or breaking API changes are documented in `README.md` and `docs/project_memory.md`.

### Traceability Matrix

- [x] Finding H-1 -> Workstream 1 -> encoded-slash open redirect and query-preservation evidence.
- [x] Finding H-2 -> Workstream 2 -> root-mounted proxy `Location` rewrite evidence.
- [x] Finding H-3 -> Workstream 3 -> matrix-parameter (`..;` / `.;`) traversal rejection evidence.
- [x] Finding H-4 -> Workstream 4 -> post-logout refresh abort and concurrent refresh-token integrity evidence.
- [x] Finding H-5 -> Workstream 5 -> revocation tombstone overflow and unknown-ID non-lockout evidence.
- [x] Finding H-6 -> Workstream 6 -> reverse-proxy login admission isolation and `LoginBindingCoordinator` cleanup evidence.
- [x] Finding H-7 -> Workstream 7 -> `Cache-Control: no-store` on `/bff/login`, `/signin-oidc`, and `/bff/user` evidence.
- [x] Finding H-8 -> Workstream 8 -> fail-fast production cookie attributes and `SessionStorage` match evidence.
- [x] Finding M-1 -> Workstream 9 -> default omission of `id_token_hint` on logout evidence.
- [x] Finding M-2 -> Workstream 10 -> immutable `KbffConfiguration` snapshot enforcement evidence.
- [x] Finding M-3 -> Workstream 11 -> RFC 9207 `iss` verification and error-callback cleanup evidence.
- [x] Finding M-4 -> Workstream 12 -> ID-token `at_hash` verification evidence.
- [x] Finding M-5 -> Workstream 13 -> missing/invalid/overflowing `expires_in` rejection evidence.
- [x] Finding M-6 -> Workstream 14 -> malformed discovery/token JSON and network-exception containment evidence.
- [x] Finding M-7 -> Workstream 15 -> proxy `Content-Type`, `Content-Encoding`, `WWW-Authenticate`, `Expires`, `Location`, and `OPTIONS` hardening evidence.
- [x] Finding M-8 -> Workstream 16 -> early-response security headers, single CSP, HSTS, and CSRF ordering evidence.
- [x] Finding M-9 -> Workstream 17 -> per-session proxy concurrency isolation evidence.
- [x] Finding M-10 -> Workstream 18 -> instance-scoped JWKS executors and single-flight refresh evidence.
- [x] Finding M-11 -> Workstream 19 -> expired-session logout cleanup and non-null `refreshTokens` API evidence.
- [x] Findings L-1 to L-6 -> Workstream 20 -> session artifact cleanup, clock skew, Host port, entropy, validation/IPv6, and dependency/README evidence.
