### Security Remediation Plan 7

Derived from: the security review completed in this session
Last updated: `2026-12-29`
Status: Complete

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [x] Use this plan to address all 16 findings (5 High, 6 Medium, 5 Low) from Security Review 7.
- [x] Work in the order below: High, Medium, then Low hardening.
- [x] Check off a task only after its implementation and verification are complete.
- [x] Keep the existing security controls and test them as changes are made.
- [x] Do not treat the completed tasks in `docs/SECURITY-PLAN.md` through `docs/SECURITY-PLAN-6.md` as evidence that the current behavior is safe.

### Execution Order & Milestones

- [x] Milestone 1 (High): Workstreams 1–5 complete and verified.
- [x] Milestone 2 (Medium): Workstreams 6–11 complete and closed.
- [x] Milestone 3 (Low / Hardening): Workstreams 12–16 complete and closed.
- [x] Milestone 4 (Release Gate): all findings closed and ready for release.

Dependencies:

- [x] Coordinate Workstreams 1, 2, and 4 together so `SessionRefreshCoordinator`, `KbffRefreshSessionStorage`, re-authentication, and logout share consistent claim, epoch, and revocation rules.
- [x] Complete Workstream 8 session transport-ID isolation alongside Workstreams 1 and 9 before finalizing session and principal keying in `KbffProxyRoutes` and `KbffAuthRoutes`.
- [x] Coordinate Workstreams 3 and 13 when updating `normalizeReturnUrl` and login transaction bounds.
- [x] Coordinate Workstreams 5 and 11 when updating `OidcService` token, ID-token, and `UserInfo` claim validation.
- [x] Coordinate Workstreams 6, 12, and 15 when updating `KbffProxyRoutes` request validation, endpoint path rules, and upstream response framing.

### Workstream 1: Refresh Coordinator Concurrency, Logout Invalidation, and Key Isolation (High)

#### Objective
- [x] Eliminate the `SessionRefreshCoordinator` data race, stop in-flight token refreshes from re-caching tokens or forwarding upstream requests after logout, and isolate coordinator keys by server-side transport session ID (`HIGH-1`).

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `presentation/route/KbffAuthRoutes.kt`, and `domain/model/KbffSession.kt`.
- [x] `KbffProxyRoutesTest.kt` and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Synchronize all reads and writes to `SessionRefreshCoordinator.Entry` fields (`refreshedSession`, `cacheExpiresAt`, `refreshFailedUntil`) and add a monotonic `invalidationEpoch: Long` guarded under `synchronized(entries)`.
- [x] Capture `invalidationEpoch` before starting `performOidcRefresh`; if `invalidate` advances the epoch during refresh, discard the refreshed session, preserve the failure/revocation state, and return `null`.
- [x] Re-check session storage revocation before forwarding the upstream proxy request when `refreshStorage == null` (standard `KbffSessionStorage` SPI).
- [x] Validate that `session.sessionId` is non-blank, and key both `SessionRefreshCoordinator` and `PerSessionConcurrencyLimiter` on the validated non-blank server-side `transportId` (or `(transportId, session.sessionId)`) rather than payload `session.sessionId` alone.

#### Test updates
- [x] Run a coroutine test with a non-`KbffRefreshSessionStorage` `KbffSessionStorage` where `oidcService.refreshTokens` suspends on a `CompletableDeferred`, `POST /bff/logout` completes, and `refreshTokens` resumes; verify `0` upstream requests are sent and `refreshedSession` stays `null`.
- [x] Confirm that two distinct server-side transport sessions cannot share cached refreshed tokens or concurrency buckets even if seeded with identical payload `sessionId` values, and reject blank `sessionId` values.

#### Done criteria
- [x] `SessionRefreshCoordinator` has no unsynchronized field accesses, logout cannot be overwritten by an in-flight refresh, and no upstream Bearer request is sent after logout completes.

### Workstream 2: Concurrent Refresh Session Availability, Multi-Instance Safety, and Session Mutation (High)

#### Objective
- [x] Keep concurrent SPA requests working during token refresh, prevent multi-instance refresh claims from destroying active sessions, and preserve valid `call.sessions.set` mutations after refresh (`HIGH-2`).

#### Affected files
- [x] `data/repository/InMemoryKbffSessionStorage.kt`, `domain/repository/KbffSessionStorage.kt`, and `presentation/route/KbffProxyRoutes.kt`.
- [x] `presentation/route/KbffAuthRoutes.kt` and `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [x] `InMemoryKbffSessionStorageTest.kt`, `KbffProxyRoutesTest.kt`, `KbffAuthRoutesTest.kt`, and `KbffOidcAuthenticationProviderTest.kt`.

#### Implementation steps
- [x] Coordinate single-instance requests (`GET /api/*`, `POST /api/*` with `X-CSRF`, `GET /bff/user`, and `kbffOidc` routes) through `SessionRefreshCoordinator` or safe claimed-session metadata lookup so an active `claimRefresh` does not look like a missing session (`401`, `403`, or `302`) while keeping `refreshToken` single-use.
- [x] Distinguish "refresh currently claimed by another instance" from "refresh failed or session expired" in `refreshWithAuthoritativeStorage`; use bounded wait-and-recheck or conflict handling without calling `call.sessions.clear<KbffSession>()` on an active remote claim.
- [x] Provide safe post-refresh session write semantics (or a conditional session update helper) so host routes calling `call.sessions.set` after a proxy token refresh do not fail with `IllegalStateException("Conditional session update required")`.
- [x] Refresh expired access tokens or preserve valid refreshable sessions on `/bff/user` and `kbffOidc` instead of clearing and revoking the server-side session when a short-lived `accessToken` expires.

#### Test updates
- [x] Exercise concurrent `GET /api/one`, `POST /api/two` (with `X-CSRF`), `GET /bff/user`, and `kbffOidc` requests backed by `InMemoryKbffSessionStorage` while `oidcService.refreshTokens` is suspended; verify one refresh runs and all concurrent calls succeed.
- [x] Simulate two BFF instances sharing `InMemoryKbffSessionStorage` during an active refresh claim and verify Instance B does not clear or revoke Instance A's session.
- [x] Test `call.sessions.set` after a committed token refresh, and test `/bff/user` and `kbffOidc` when `accessToken` is expired and `refreshToken` is still valid.

#### Done criteria
- [x] Concurrent SPA calls do not fail with false `401`/`403`/`302` errors during token refresh, multi-instance contention preserves active sessions, and post-refresh session updates do not throw `500`.

### Workstream 3: Login Admission Rate Limiting, Proxy Header Trust, and Parent-Session Bounds (High)

#### Objective
- [x] Prevent unauthenticated global login lockouts (`429` / `503`), coordinator memory leaks, and `500` errors on `/bff/login` (`HIGH-3`).

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffRouteHelpers.kt`, and `presentation/auth/KbffSecurity.kt`.
- [x] `README.md`, `docs/KBFF-USER-DOCS.md`, and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Bound `parentSessionId` length (for example, `<= 128` characters) and verify that `sessionStorage` holds an active or claimed session for `parentSessionId` before registering it in `LoginBindingCoordinator.parents`.
- [x] Bound `returnUrl` length (for example, `<= 2048` characters) in `normalizeReturnUrl` so oversized values fall back to `"/"` instead of exceeding `maxSessionBytes`.
- [x] Roll back newly created `bindings`, `browsers`, and `parents` entries in `LoginBindingCoordinator` when `loginTransactionStorage.write` or `getAuthorizationUrl` fails, and catch `IllegalArgumentException` alongside `SessionCapacityExceededException`.
- [x] Bound client key length in `LoginAdmissionController`, review shared-proxy login rate-limit defaults, and document safe `ForwardedHeaders` / `XForwardedHeaders` setups (such as `useLastProxy()` or explicit trusted proxy hops rather than leftmost `X-Forwarded-For`).

#### Test updates
- [x] Send `GET /bff/login` requests with nonexistent and oversized `BFF_SESSION` cookies and confirm `LoginBindingCoordinator.parents` does not retain them.
- [x] Send `GET /bff/login` with an oversized `returnUrl` and confirm it normalizes to `"/"` without returning `500` or leaking coordinator entries.
- [x] Simulate `loginTransactionStorage.write` capacity and size failures and confirm `bindings`, `browsers`, and `parents` entries roll back cleanly.

#### Done criteria
- [x] Unauthenticated callers cannot lock out `LoginBindingCoordinator.parents` for 8 hours, leak `browsers` entries on failed login starts, trigger `500` with long `returnUrl` inputs, or rely on unsafe `X-Forwarded-For` documentation.

### Workstream 4: Prior Session Revocation on Re-Authentication and Logout During Refresh Commit (High)

#### Objective
- [x] Revoke prior sessions reliably during re-authentication, complete CSRF-verified logouts when an in-flight refresh commits concurrently, and record tombstones for pre-revoked session IDs (`HIGH-4`).

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and `data/repository/InMemoryKbffSessionStorage.kt`.
- [x] `KbffAuthRoutesTest.kt` and `InMemoryKbffSessionStorageTest.kt`.

#### Implementation steps
- [x] Check the return value of `invalidateClaimedSession(claimedPriorContext.transportId, claimedPriorContext.claimedSnapshot)` in `/signin-oidc`; if it returns `false` because the refresh committed mid-callback, call `configuredStorage.invalidate(claimedPriorContext.transportId)` immediately.
- [x] In `POST /bff/logout`, once `X-CSRF` is verified against `claimedSnapshot`, revoke the session unconditionally via `storage.invalidate(sessionId)` (or fall back to `storage.invalidate(sessionId)` when `invalidateClaimedSession` returns `false`) and clear the session cookie instead of returning `503`.
- [x] Record a revocation tombstone in `InMemoryKbffSessionStorage.revoke` even when `id` has not yet been written so a delayed initial `write(id, value)` cannot create an already-revoked session.

#### Test updates
- [x] Suspend `oidcService.exchangeCodeForTokens` during `/signin-oidc` while a claimed prior session calls `commitRefresh`, resume the callback, and confirm `storage.readSession(priorTransportId)` returns `Either.Left`.
- [x] Commit an in-flight refresh between `resolveLogoutSessionContext` and invalidation during `POST /bff/logout`; confirm `200 OK`, cleared cookie headers, and revoked storage state.
- [x] Confirm in `InMemoryKbffSessionStorageTest` that calling `invalidate(id)` before `write(id, value)` rejects the subsequent write.

#### Done criteria
- [x] Prior sessions never survive re-authentication when a refresh commits mid-callback, CSRF-verified logout succeeds across concurrent refresh commits, and pre-revoked session IDs stay invalidated.

### Workstream 5: UserInfo Authentication-Context Claim Isolation and Null Claim Handling (High)

#### Objective
- [x] Prevent unsigned `UserInfo` responses from spoofing signed ID-token authentication-context claims and stop JSON `null` values from coercing to `"null"` or `""` (`HIGH-5`).

#### Affected files
- [x] `domain/service/OidcService.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`, and `presentation/route/KbffAuthRoutes.kt`.
- [x] `OidcServiceTest.kt` and `OidcServiceIdTokenValidationTest.kt`.

#### Implementation steps
- [x] Filter out JWT and OIDC protocol and authentication-context claims (`iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `auth_time`, `nonce`, `acr`, `amr`, `at_hash`, `c_hash`, `sid`, `jti`) in `OidcService.getUserInfoClaims` so those claims come only from the cryptographically verified ID token.
- [x] Replace `element.content` on `JsonPrimitive` in `getUserInfoClaims` with `element.contentOrNull` (or an explicit `element !is JsonNull` check) so JSON `null` values are omitted instead of becoming `"null"`.
- [x] Skip `null` claim values in `parseAndValidateIdToken` instead of converting them to empty strings (`""`).

#### Test updates
- [x] Test `OidcService.getUserInfoClaims` with `{"sub":"user-123","role":null,"email":null,"auth_time":9999999999,"acr":"urn:mfa","amr":["mfa"],"iss":"https://evil.example.com"}` and confirm protocol/authentication-context claims and `null` fields are absent from the returned claims.
- [x] Test `parseAndValidateIdToken` with explicit `null` claim values in the ID token payload and confirm no `""` claims are emitted.

#### Done criteria
- [x] `UserInfo` responses cannot inject or override `auth_time`, `acr`, `amr`, or JWT protocol claims, and `null` claim values are omitted cleanly.

### Workstream 6: Canonical HTTP Method Enforcement on Proxy Routes (Medium)

#### Objective
- [x] Prevent lowercase HTTP method tokens from bypassing read-only request-body stripping on proxy endpoints (`MEDIUM-1`).

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `KbffProxyRoutesTest.kt`, and `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Reject any proxy request whose `request.httpMethod.value` is not strictly canonical uppercase (`request.httpMethod.value != request.httpMethod.value.uppercase()`) with `400 Bad Request` or `405 Method Not Allowed`.
- [x] Forward `HttpMethod.parse(normalizedMethod)` and evaluate request-body stripping rules against the canonical method.

#### Test updates
- [x] Send raw HTTP/1.1 `get` and `head` requests with a JSON body and `Content-Type` header to a `GET`-only proxy endpoint through a real engine; confirm `400` or `405` and `0` upstream hits.

#### Done criteria
- [x] Non-canonical HTTP method casing cannot forward bodies or lowercase methods to upstream services.

### Workstream 7: `/bff/user` Fetch-Metadata Guards and `nosniff` Enforcement (Medium)

#### Objective
- [x] Protect `/bff/user` from cross-site or top-level navigation disclosure, enforce `X-Content-Type-Options: nosniff` directly on auth routes, and fail closed when `csrfToken` is absent (`MEDIUM-2`).

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Reject `/bff/user` requests with `403 Forbidden` when `Sec-Fetch-Site` is present and not `same-origin` or `none`, or when `Sec-Fetch-Dest` indicates navigation or document embedding (`document`, `iframe`, `frame`, `embed`, `object`).
- [x] Set `X-Content-Type-Options: nosniff` directly on auth route responses even when `installKbffSecurityHeaders` is not installed.
- [x] Fail closed (`401` or `403`) on `/bff/user` if `session.csrfToken.isNullOrBlank()`.

#### Test updates
- [x] Test `GET /bff/user` with `Sec-Fetch-Site: cross-site`, `Sec-Fetch-Site: same-site`, and `Sec-Fetch-Dest: document` / `iframe`, confirming `403 Forbidden`.
- [x] Test `GET /bff/user` with `Sec-Fetch-Site: same-origin` and `Sec-Fetch-Mode: cors`, confirming `200 OK` and `X-Content-Type-Options: nosniff`, and confirm sessions with null or blank `csrfToken` fail closed.

#### Done criteria
- [x] Browser navigations and cross-site subresource requests to `/bff/user` are rejected, `nosniff` is always sent, and `/bff/user` never returns `"csrfToken": null`.

### Workstream 8: Standalone Cookie Validation, `kbffOidc` CSRF Alignment, and Session-ID Attribute Isolation (Medium)

#### Objective
- [x] Enforce production cookie validation across all KBFF entry points, keep `kbffOidc` CSRF settings synchronized with `KbffConfiguration`, and isolate `KbffSession` transport IDs from other Ktor session cookies (`MEDIUM-3`).

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffProxyRoutes.kt`, `presentation/auth/KbffSecurity.kt`, and `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [x] `README.md`, `docs/KBFF-USER-DOCS.md`, `KbffProxyRoutesTest.kt`, `KbffOidcAuthenticationProviderTest.kt`, and `SessionTest.kt`.

#### Implementation steps
- [x] Call `validateKbffSessionConfiguration` from `kbffProxyRoutes`, `installKbffCsrfProtection`, and `kbffOidc` (when application context is available) so split services without `kbffAuthRoutes` enforce production `__Host-`, `Secure`, `HttpOnly`, and `SameSite` rules at startup.
- [x] Provide a `kbffOidc` overload or configuration helper accepting `KbffConfiguration`, validate `KbffOidcAuthenticationProvider.Config.security` directly, and update `docs/KBFF-USER-DOCS.md` so custom `csrfHeaderName` and `enableCsrf` policies do not drift.
- [x] Resolve and store `KbffSession` transport IDs without colliding on Ktor's shared `AttributeKey<String>("SessionId")` when a host registers additional server-side `SessionProvider` cookies.

#### Test updates
- [x] Confirm that mounting `kbffProxyRoutes` or `installKbffCsrfProtection` without `kbffAuthRoutes` in production mode rejects insecure cookie settings at startup.
- [x] Test custom `csrfHeaderName` enforcement through `kbffOidc(name, kbffConfig)` and reject invalid CSRF header names in `Config.security`.
- [x] Register a second `cookie<OtherSession>(..., otherStorage)` alongside `KbffSession` and verify transport IDs never cross-contaminate across session types.

#### Done criteria
- [x] All KBFF features enforce startup cookie validation, `kbffOidc` matches `KbffConfiguration.security`, and multiple Ktor session cookies operate without session-ID collisions.

### Workstream 9: Per-Principal Proxy Concurrency Quotas (Medium)

#### Objective
- [x] Stop one authenticated user from opening multiple sessions to exhaust all global proxy concurrency permits (`503`) via slow-read downloads (`MEDIUM-4`).

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `domain/model/KbffConfiguration.kt`, and `KbffProxyRoutesTest.kt`.

#### Implementation steps
- [x] Enforce a per-principal (`sub` claim) concurrency quota in addition to the per-session quota (or tighten default per-actor limits relative to `maxConcurrentRequests`).
- [x] Release per-principal and per-session permits reliably when response streaming finishes, times out, or cancels.

#### Test updates
- [x] Open multiple distinct sessions sharing the same `sub` claim holding slow-reading streaming downloads and verify that one user cannot consume all global permits or block requests from a different `sub`.

#### Done criteria
- [x] A single authenticated user across multiple browser sessions cannot starve global proxy capacity for other users.

### Workstream 10: Extended TLS Trust Manager and `HttpClient` Trust Boundaries (Medium)

#### Objective
- [x] Preserve JSSE hostname/SAN verification in custom CA trust managers, remove or deprecate the no-op `oidc.sslTrustAll` flag, and separate OIDC custom CA trust from upstream proxy TLS (`MEDIUM-5`).

#### Affected files
- [x] `domain/util/SslTrustUtils.kt`, `domain/service/OidcService.kt`, `domain/model/KbffConfiguration.kt`, and `presentation/route/KbffProxyRoutes.kt`.
- [x] `README.md`, `docs/KBFF-USER-DOCS.md`, `SecurityUtilsTest.kt`, and `OidcServiceTest.kt`.

#### Implementation steps
- [x] Implement `X509ExtendedTrustManager` in `loadCombinedTrustManager`, delegating the `Socket` and `SSLEngine` `checkServerTrusted` and `checkClientTrusted` overloads so endpoint identification and SAN checks remain active.
- [x] Remove or deprecate `oidc.sslTrustAll` so the configuration DSL does not advertise a non-functional TLS bypass knob.
- [x] Provide a public, hostname-verifying client TLS trust helper or separate `oidcHttpClient` / `proxyHttpClient` wiring and documentation so private OIDC CA certificates do not weaken upstream proxy TLS verification.

#### Test updates
- [x] Unit test `loadCombinedTrustManager` as an `X509ExtendedTrustManager` with `SSLParameters.endpointIdentificationAlgorithm = "HTTPS"` over both `SSLSocket` and `SSLEngine`, including mismatched hostnames and IP literals.
- [x] Verify configuration behavior and documentation for `sslCertificatePath`, `sslTrustAll`, and separate OIDC/proxy HTTP clients.

#### Done criteria
- [x] `loadCombinedTrustManager` enforces `X509ExtendedTrustManager` endpoint identification, `sslTrustAll` no longer misleads integrators, and custom OIDC CA trust stays isolated from proxy TLS.

### Workstream 11: Strict OAuth 2.0 and OIDC Callback and Token Protocol Validation (Medium)

#### Objective
- [x] Enforce `Bearer` token types, reject duplicate callback query parameters and empty `error=` responses, and reject blank ID-token `sub` claims inside `OidcService` (`MEDIUM-6`).

#### Affected files
- [x] `domain/service/OidcService.kt` and `presentation/route/KbffAuthRoutes.kt`.
- [x] `OidcServiceTest.kt`, `OidcServiceIdTokenValidationTest.kt`, and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Require `token_type` to equal `"Bearer"` (case-insensitive) in `OidcService.mapJsonToSession` before accepting access tokens for Bearer proxy forwarding.
- [x] Reject `/signin-oidc` requests when `code`, `state`, `error`, or `iss` appears more than once (`call.parameters.getAll(name).size > 1`), per RFC 6749 §3.1 and RFC 9207 §2.4.
- [x] Check `call.parameters.contains("error")` in `/signin-oidc` so empty `?error=` responses fail closed without attempting authorization-code exchange.
- [x] Enforce `!claims.subject.isNullOrBlank()` directly inside `OidcService.parseAndValidateIdToken`.

#### Test updates
- [x] Test non-Bearer `token_type` values (such as `"DPoP"` and missing `token_type`), duplicate callback parameters (`?code=a&code=b`, `?iss=https://good&iss=https://evil`), empty `?error=&code=a&state=s`, and blank `"sub": " "` in `OidcService` and `KbffAuthRoutes` tests.

#### Done criteria
- [x] Non-Bearer tokens, duplicate callback parameters, empty `error=` parameters, and blank ID-token subjects are all rejected fail-closed.

### Workstream 12: Upstream `1xx`, `204`, `205`, and `304` Proxy Framing and Header Handling (Low)

#### Objective
- [x] Preserve valid HTTP framing on bodyless upstream statuses (`204`, `205`, `304`) and reject unexpected `1xx` upstream responses (`LOW-1`).

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `KbffProxyRoutesTest.kt`, and `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Reject `100..199` upstream status codes (such as `101 Switching Protocols`) with `502 Bad Gateway`.
- [x] Handle `204 No Content`, `205 Reset Content`, `304 Not Modified`, and `HEAD` responses without injecting `Content-Type: application/octet-stream` or `Content-Disposition: attachment` and without streaming a body.

#### Test updates
- [x] Test upstream `204 No Content` (on `DELETE`), `205 Reset Content`, `304 Not Modified` (with `ETag`), and `101 Switching Protocols` through a real Netty engine in `KbffProxySecurityIntegrationTest`.

#### Done criteria
- [x] Bodyless upstream responses return clean headers without framing failures or synthetic download headers, and `1xx` upstream responses fail closed with `502`.

### Workstream 13: Embedded Slash and Dot-Segment Rejection in `normalizeReturnUrl` (Low)

#### Objective
- [x] Prevent internal `//` and dot segments in `returnUrl` from normalizing into client-side protocol-relative redirects (`LOW-2`).

#### Affected files
- [x] `presentation/route/KbffRouteHelpers.kt`, `KbffAuthRoutesTest.kt`, and `UriUtilsTest.kt`.

#### Implementation steps
- [x] Reject paths containing `"//"` or dot segments (`"."` or `".."`) inside `isSafeRelativePath`.

#### Test updates
- [x] Test `/.//evil.example.com`, `/app/../evil`, `/app/./dashboard`, and `/app//evil` in `normalizeReturnUrl` tests and confirm fallback to `"/"`.

#### Done criteria
- [x] `normalizeReturnUrl` permits only normalized single-slash relative paths without dot segments or embedded `//`.

### Workstream 14: Atomic Pre-Request JWKS Refresh Throttling (Low)

#### Objective
- [x] Rate-limit outbound JWKS requests atomically even when upstream JWKS fetches fail or time out (`LOW-3`).

#### Affected files
- [x] `domain/service/OidcService.kt` and `OidcServiceIdTokenValidationTest.kt`.

#### Implementation steps
- [x] Use an atomic `compareAndSet` loop in `checkJwksRateLimit()` to claim the refresh interval timestamp before opening the `HttpURLConnection`.

#### Test updates
- [x] Run 10 rapid validation calls against a mock JWKS server returning `500` and verify at most `1` outbound JWKS HTTP request occurs within `JWKS_REFRESH_INTERVAL_MILLIS`.

#### Done criteria
- [x] Failing and concurrent JWKS fetches respect `JWKS_REFRESH_INTERVAL_MILLIS` without unthrottled retries.

### Workstream 15: Security Header Validation, Duplicate CSRF Rejection, Root Proxy Path Guard, and Secret Serialization (Low)

#### Objective
- [x] Harden `KbffConfiguration` validation, reject duplicate `X-CSRF` headers, prevent root/auth route shadowing in proxy paths, and stop accidental `clientSecret` JSON serialization (`LOW-4`).

#### Affected files
- [x] `domain/model/KbffConfiguration.kt` and `presentation/auth/KbffSecurity.kt`.
- [x] `KbffConfigurationSecurityTest.kt` and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Validate `csp`, `frameOptions`, `contentTypeOptions`, and `permissionsPolicy` against CR/LF/control characters in `KbffConfiguration.validate()`, and restrict `frameOptions` to valid values (`DENY`, `SAMEORIGIN`, or explicit empty opt-out).
- [x] Require `request.headers.getAll(security.csrfHeaderName)` to have at most one value in `verifyCsrfToken`, rejecting duplicate CSRF headers with `403 Forbidden`.
- [x] Reject `endpoint.path == "/"` and reserved auth/callback prefixes (`/bff` and `callbackPath`) in `validateProxyEndpointPath`.
- [x] Prevent `Json.encodeToString` from emitting `OidcConfiguration.clientSecret` in cleartext by default (for example, via a redacting serializer, `@Transient` default, or explicit secret wrapper).

#### Test updates
- [x] Add tests in `KbffConfigurationSecurityTest` for control characters in `SecurityConfiguration`, invalid `frameOptions`, `endpoint("/", ...)`, reserved `/bff` proxy paths, and `clientSecret` JSON serialization redaction.
- [x] Add tests confirming requests with duplicate `X-CSRF` headers fail with `403 Forbidden`.

#### Done criteria
- [x] Malformed security headers, root/reserved proxy paths, and duplicate CSRF headers are rejected, and `clientSecret` is never emitted in cleartext by default serialization.

### Workstream 16: Release Artifact Signing, Version Catalog Hygiene, Cookie `Max-Age`, and `.gitignore` Secret Patterns (Low)

#### Objective
- [x] Enforce release artifact signing on Central publications, centralize the Nimbus version in `libs.versions.toml`, bound persistent cookie `Max-Age`, and ignore local secret/OS files in `.gitignore` (`LOW-5`).

#### Affected files
- [x] `build.gradle.kts`, `gradle/libs.versions.toml`, and `.gitignore`.
- [x] `presentation/route/KbffAuthRoutes.kt`, `README.md`, `docs/KBFF-USER-DOCS.md`, `BuildSecurityPolicyTest.kt`, and `SessionTest.kt`.

#### Implementation steps
- [x] Fail the Gradle build when running non-local Maven Central publication tasks without `signingInMemoryKey` and `signingInMemoryKeyPassword`.
- [x] Move the inline `nimbus-oauth2-oidc-sdk` version (`11.39.1`) in `gradle/libs.versions.toml` into `[versions]` using `version.ref`.
- [x] Validate or bound `cookie.maxAgeInSeconds` in `validateKbffSessionConfiguration` (requiring session-scoped cookies or `<= ABSOLUTE_TIMEOUT_MILLIS / 1000` in production rather than Ktor's 7-day default) and document the setting.
- [x] Add `.DS_Store` and key/keystore patterns (`*.pem`, `*.key`, `*.p12`, `*.jks`, `*.keystore`, with `!src/test/resources/security/kbff-test-keystore.p12`) to `.gitignore`.

#### Test updates
- [x] Extend `BuildSecurityPolicyTest` to verify catalog `version.ref` usage across `[libraries]`, `.gitignore` secret/keystore exclusions, and mandatory release signing enforcement.
- [x] Test `validateKbffSessionConfiguration` in production mode when `cookie.maxAgeInSeconds` exceeds the allowed session lifetime.

#### Done criteria
- [x] Non-local releases fail fast without signing credentials, all catalog libraries use `[versions]`, `.gitignore` blocks secret artifacts, and production cookie `Max-Age` cannot exceed the session lifetime policy.

### Release Gate Checklist

- [x] Workstreams 1–16 are complete and closed, with implementation and verification evidence for every finding.
- [x] Targeted session, authentication, OIDC, proxy, configuration, and build policy checks pass (`./gradlew check` with 0 failures).
- [x] Cyclomatic complexity is checked across modified files, and any high-complexity functions are simplified before closing the plan.
- [x] Deployment-style tests cover a real Netty HTTP engine, both `InMemoryKbffSessionStorage` (`KbffRefreshSessionStorage`) and non-refresh `KbffSessionStorage` implementations, concurrent refresh/logout races, and multi-instance contention.
- [x] Existing controls remain effective: PKCE (`S256`), `state`, `nonce`, `at_hash`, RFC 9207 `iss` checks, `__Host-` cookie enforcement, constant-time CSRF verification, proxy header/content-type isolation, and pinned CI/Gradle checksums.
- [x] `README.md`, `docs/KBFF-USER-DOCS.md`, and `docs/project_memory.md` are updated with any changed configuration contracts, Gotchas, and test coverage areas.

### Traceability Matrix

- [x] `HIGH-1` -> Workstream 1 -> coordinator synchronization, logout epoch invalidation, and transport-ID isolation evidence.
- [x] `HIGH-2` -> Workstream 2 -> concurrent SPA refresh availability, multi-instance claim safety, and post-refresh `sessions.set` evidence.
- [x] `HIGH-3` -> Workstream 3 -> validated `parentSessionId` registration, `returnUrl` length bounds, coordinator rollback, and proxy IP trust evidence.
- [x] `HIGH-4` -> Workstream 4 -> re-authentication prior-session revocation, concurrent refresh-commit logout completion, and pre-write tombstone evidence.
- [x] `HIGH-5` -> Workstream 5 -> `UserInfo` authentication-context claim denylist and `JsonNull` / null-claim omission evidence.
- [x] `MEDIUM-1` -> Workstream 6 -> canonical uppercase HTTP method enforcement and read-only body rejection evidence.
- [x] `MEDIUM-2` -> Workstream 7 -> `/bff/user` Fetch-Metadata guards, `nosniff` header, and non-blank `csrfToken` evidence.
- [x] `MEDIUM-3` -> Workstream 8 -> standalone startup cookie validation, `kbffOidc` CSRF synchronization, and multi-cookie `SessionId` isolation evidence.
- [x] `MEDIUM-4` -> Workstream 9 -> per-principal (`sub`) proxy concurrency quota enforcement under slow-read streaming evidence.
- [x] `MEDIUM-5` -> Workstream 10 -> `X509ExtendedTrustManager` hostname/SAN verification, `sslTrustAll` removal/deprecation, and TLS client separation evidence.
- [x] `MEDIUM-6` -> Workstream 11 -> `Bearer` `token_type` validation, duplicate callback parameter rejection, empty `error=` handling, and non-blank `sub` evidence.
- [x] `LOW-1` -> Workstream 12 -> `1xx` upstream rejection and bodyless `204`/`205`/`304` proxy framing evidence.
- [x] `LOW-2` -> Workstream 13 -> embedded `//` and dot-segment rejection in `normalizeReturnUrl` evidence.
- [x] `LOW-3` -> Workstream 14 -> atomic pre-request JWKS refresh rate-limiting on upstream errors evidence.
- [x] `LOW-4` -> Workstream 15 -> `SecurityConfiguration` header validation, duplicate CSRF rejection, root/reserved proxy path rejection, and `clientSecret` serialization redaction evidence.
- [x] `LOW-5` -> Workstream 16 -> mandatory release signing, version catalog reference, `cookie.maxAgeInSeconds` bound, and `.gitignore` secret-pattern evidence.
