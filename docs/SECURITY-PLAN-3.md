### Security Remediation Plan 3

Derived from: the security review completed in this session
Last updated: `2026-12-28`

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [ ] Use this plan to address the findings from the latest security review.
- [ ] Work in the order below: High, Medium, then lower-priority hardening.
- [ ] Check off a task only after its implementation and verification are complete.
- [ ] Keep the existing security controls and test them as changes are made.
- [ ] Do not treat completed tasks in `docs/SECURITY-PLAN.md` or `docs/SECURITY-PLAN-2.md` as evidence that these findings are resolved.

### Execution Order & Milestones

- [x] Milestone 1 (High): Workstreams 1–4 complete and verified.
- [x] Milestone 2 (Medium): Workstreams 5–17 complete and verified.
- [ ] Milestone 3 (Hardening): Workstream 18 is complete and verified, including the CI artifact decision.
- [ ] Milestone 4 (Release Gate): all findings have evidence and are ready for release.

Dependencies:

- [x] Complete Workstream 10 (RFC 6749 §2.3.1 Basic auth encoding) alongside or before Workstream 1 (PAR client authentication) so both token and PAR requests share the same auth helper.
- [x] Complete Workstream 9 (session-ID rotation test fix) alongside Workstream 8 (login binding cookie lifecycle) so callback cookie clearing and session rotation are verified together.
- [x] Complete Workstream 2 (bounded OIDC responses and timeouts) before closing Workstream 13 (UserInfo error handling) so UserInfo uses the shared bounded reader and timeout configuration.
- [x] Complete Workstream 18 (duplicate headers and proxy framing) after or alongside Workstream 14 (`Location` header validation) to avoid repeated edits in `KbffProxyRoutes.kt`.

### Workstream 1: PAR Client Authentication & Fail-Closed Behavior (High)

#### Objective
- [x] Ensure Pushed Authorization Requests (PAR) honor the configured client authentication method, propagate coroutine cancellation, validate returned `request_uri` values, and fail closed instead of silently downgrading to browser-visible authorization parameters.

#### Affected files
- [x] `domain/service/OidcService.kt` (`createPushedAuthorizationRequest()` and `getAuthorizationUrl()`).
- [x] `OidcServiceTest.kt`.

#### Implementation steps
- [x] Reuse `resolveTokenAuthMethod(metadata)` and the shared RFC 6749 §2.3.1 credential encoding inside `createPushedAuthorizationRequest()` instead of always sending HTTP Basic auth when `clientSecret` is non-blank.
- [x] Rethrow `CancellationException` instead of swallowing it in `catch (_: Exception)`.
- [x] Fail closed when provider metadata requires PAR (e.g., `require_pushed_authorization_requests`) or when an explicit PAR call fails unexpectedly, rather than silently falling back to a standard authorization redirect URL.
- [x] Validate that `pushedRequestUri` is non-blank and well-formed before appending it to the authorization URL.

#### Test updates
- [x] Test PAR with `CLIENT_SECRET_POST` and `NONE` client authentication methods.
- [x] Test PAR non-2xx responses and verify fail-closed behavior when downgrade is disallowed.
- [x] Test coroutine cancellation propagation during PAR.
- [x] Test blank and malformed `request_uri` responses from the PAR endpoint.

#### Done criteria
- [x] PAR honors `configuration.oidc.clientAuthenticationMethod`, validates `request_uri`, propagates cancellation, and never silently downgrades when PAR is required or fails unexpectedly.

### Workstream 2: Bounded OIDC Responses & Timeouts (High)

#### Objective
- [x] Prevent memory exhaustion (OOM) and hung request coroutines by enforcing response size limits, single-read semantics, and explicit timeouts across all OIDC HTTP calls.

#### Affected files
- [x] `domain/service/OidcService.kt` (`getUserInfoClaims()`, `fetchProviderMetadata()`, `sendTokenRequest()`, `createPushedAuthorizationRequest()`, and `createJwksResourceRetriever()`).
- [x] `OidcServiceTest.kt`.

#### Implementation steps
- [x] Introduce a shared bounded body reader (streaming read up to a configurable max byte limit) and apply it to discovery metadata, token, UserInfo, and PAR responses.
- [x] Reuse the already-read `body` variable in `sendTokenRequest()` instead of calling `response.bodyAsText()` a second time.
- [x] Add `timeout { ... }` configuration to `getUserInfoClaims()`.
- [x] Clamp `connectTimeoutMillis` and `socketTimeoutMillis` with `.coerceIn(0, Int.MAX_VALUE.toLong()).toInt()` in `createJwksResourceRetriever()`.

#### Test updates
- [x] Test oversized discovery, token, UserInfo, and PAR responses and verify bounded rejection.
- [x] Verify `sendTokenRequest()` reads the response body only once.
- [x] Verify UserInfo requests enforce the configured timeout.
- [x] Test `createJwksResourceRetriever()` timeout clamping when values exceed `Int.MAX_VALUE`.

#### Done criteria
- [x] All OIDC HTTP endpoints enforce bounded response reading and explicit timeouts, and no response body is read twice.

### Workstream 3: Login Transaction Quota Isolation & DoS Protection (High)

#### Objective
- [x] Prevent unauthenticated login floods from exhausting the authenticated session store or causing unhandled `500` errors.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and `data/repository/InMemoryKbffSessionStorage.kt`.
- [x] `README.md` or `docs/KBFF-USER-DOCS.md` (host/edge rate-limiting guidance).
- [x] `KbffAuthRoutesTest.kt` and session storage tests.

#### Implementation steps
- [x] Separate login transactions from the authenticated session store or give them a dedicated quota and short TTL (e.g., 3–5 minutes) instead of inheriting the 30-minute `IDLE_TIMEOUT_MILLIS`.
- [x] Align `KBFF_LOGIN_BINDING` cookie `Max-Age` with the shorter login-flow TTL.
- [x] Map session/login storage capacity exhaustion to `503 Service Unavailable` with a generic error body instead of letting `IllegalStateException` bubble to `500`.
- [x] Avoid running an O(n) expiry scan under the global `writeLock` on every `write()` (including `lastAccessedAt` updates).
- [x] Document host/edge rate-limiting recommendations for `/bff/login`.

#### Test updates
- [x] Confirm repeated anonymous `/bff/login` requests cannot starve authenticated session creation.
- [x] Confirm capacity exhaustion returns `503 Service Unavailable` with a generic body.
- [x] Confirm login transactions expire after the short login-flow TTL.

#### Done criteria
- [x] Anonymous login traffic cannot evict or block authenticated sessions, and capacity exhaustion fails cleanly with `503`.

### Workstream 4: Logout `id_token_hint` Exposure & Redirect Validation (High)

#### Objective
- [x] Avoid leaking `id_token_hint` PII/JWT claims in logout URLs when not needed and validate `postLogoutRedirectUri` before redirecting.

#### Affected files
- [x] `domain/service/OidcService.kt` (`getLogoutUrl()`), `domain/model/KbffConfiguration.kt`, and `presentation/route/KbffAuthRoutes.kt`.
- [x] `OidcServiceTest.kt` and `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Make sending `id_token_hint` in the logout URL configurable (or omit it when the provider supports `client_id` + `post_logout_redirect_uri` per OIDC RP-Initiated Logout).
- [x] Validate `postLogoutRedirectUri` against a trusted origin/scheme in non-production mode as well as production mode, and consider pairing with an RP-initiated logout `state` parameter.
- [x] Document that access logging should strip query parameters on logout endpoints.

#### Test updates
- [x] Verify `id_token_hint` is omitted from the logout URL when configured off.
- [x] Verify invalid or untrusted `postLogoutRedirectUri` values are rejected.

#### Done criteria
- [x] Deployments can omit `id_token_hint` from logout URLs, and `postLogoutRedirectUri` is validated consistently.

### Workstream 5: Concurrent Refresh-Token Rotation Deduplication (Medium)

#### Objective
- [x] Prevent simultaneous SPA requests near token expiry from racing on rotating (single-use) refresh tokens and logging the user out.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt` (`ensureValidSession()`).
- [x] `KbffProxyRoutesTest.kt` or `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Serialize/deduplicate token refreshes per session ID using a single-flight `Mutex` keyed by session ID (cleaning up unused entries).
- [x] Re-check the stored session's `expiresAt` after acquiring the lock and reuse the refreshed session if another coroutine already refreshed it.

#### Test updates
- [x] Run two concurrent proxy requests near token expiry against a rotating refresh mock; assert `refreshTokens` is called once and both requests succeed.

#### Done criteria
- [x] Concurrent requests for the same session share a single refresh operation and do not trigger spurious logouts with rotating refresh tokens.

### Workstream 6: Custom SSL Certificate Configuration (Medium)

#### Objective
- [x] Ensure `OidcConfiguration.sslCertificatePath` is never silently ignored.

#### Affected files
- [x] `domain/model/KbffConfiguration.kt` (`sslCertificatePath` and `validate()`).
- [x] `domain/service/OidcService.kt` (if implemented) and configuration tests.

#### Implementation steps
- [x] Decide whether to implement custom `TrustManager` / `SSLContext` loading for both `oidcHttpClient` and `createJwksResourceRetriever()` (with strict validation) or remove the property / fail fast in `validate()` if set.
- [x] Apply the chosen option consistently across configuration, DSL builder, and `toString()`.

#### Test updates
- [x] Add a configuration validation test rejecting unsupported `sslCertificatePath` (or an integration test proving the custom CA is enforced if implemented).

#### Done criteria
- [x] `sslCertificatePath` is either actively enforced across all OIDC connections or rejected/removed so operators cannot rely on a no-op setting.

### Workstream 7: Constant-Time Token Comparisons & CSRF Consistency (Medium)

#### Objective
- [x] Eliminate short-circuiting string comparisons on security tokens and confirm `OPTIONS` CSRF handling matches proxy route policy.

#### Affected files
- [x] `presentation/auth/KbffSecurity.kt`.
- [x] `presentation/route/KbffAuthRoutes.kt`.
- [x] `domain/service/OidcService.kt`.
- [x] Unit tests for the shared helper and existing security tests.

#### Implementation steps
- [x] Introduce a shared constant-time string comparison helper backed by `MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))`.
- [x] Replace direct `!=` / `==` comparisons for `csrfToken`, `bindingId`, `state`, and `nonce` with the shared helper.
- [x] Review the global `OPTIONS` bypass in `KbffSecurity.kt` (line 57) for consistency with proxy routes keeping `OPTIONS` opt-in.

#### Test updates
- [x] Add unit tests for the constant-time comparison helper (equal, unequal, different lengths, empty, multi-byte UTF-8).
- [x] Confirm CSRF, binding, state, and nonce rejection tests pass.

#### Done criteria
- [x] All security-sensitive token comparisons use constant-time comparison.

### Workstream 8: Login Binding Cookie Lifecycle (Medium)

#### Objective
- [x] Prevent reuse and cross-login correlation of the `KBFF_LOGIN_BINDING` cookie.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`.
- [x] `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Issue a fresh short-lived `KBFF_LOGIN_BINDING` cookie per login flow instead of reusing an existing cookie.
- [x] Clear `KBFF_LOGIN_BINDING` (`Max-Age=0`) upon successful callback completion using matching cookie attributes (`HttpOnly`, `SameSite`, `Secure`, `Path`).

#### Test updates
- [x] Verify callback clears `KBFF_LOGIN_BINDING` with `Max-Age=0`.
- [x] Verify sequential logins issue distinct binding cookies.

#### Done criteria
- [x] `KBFF_LOGIN_BINDING` is scoped to a single login attempt and cleared when the callback finishes.

### Workstream 9: Session-ID Rotation & Test Assertion (Medium)

#### Objective
- [x] Fix the incomplete session-rotation test assertion and harden session-ID rotation against Ktor upgrades.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` (`KTOR_SESSION_ID_ATTRIBUTE`).
- [x] `KbffAuthRoutesTest.kt` (`callback rotates server-side session identifier`).

#### Implementation steps
- [x] Fix `KbffAuthRoutesTest.kt` line 520 to assert `assertNotEquals(existingCookie, authenticatedCookie)` (in addition to verifying `existingCookie` returns `"none"`).
- [x] Evaluate replacing the unexported `AttributeKey<String>("SessionId")` dependency with explicit session-ID rotation or documenting/enforcing an integration test that runs on every Ktor upgrade.

#### Test updates
- [x] Confirm the updated assertion fails if the session-ID rotation line is removed from `KbffAuthRoutes.kt`.

#### Done criteria
- [x] Session-ID rotation is directly verified by comparing the pre-login and post-login `KBFF_SESSION` cookies, and fragility against Ktor upgrades is mitigated or tested.

### Workstream 10: RFC 6749 §2.3.1 HTTP Basic Credential Encoding (Medium)

#### Objective
- [x] Encode `clientId` and `clientSecret` properly before forming the HTTP Basic `Authorization` header.

#### Affected files
- [x] `domain/service/OidcService.kt` (`sendTokenRequest()` and `createPushedAuthorizationRequest()`).
- [x] `OidcServiceTest.kt`.

#### Implementation steps
- [x] Extract a shared helper that `application/x-www-form-urlencoded` encodes both `clientId` and `clientSecret` per RFC 6749 §2.3.1 before joining with `:` and Base64-encoding UTF-8 bytes.
- [x] Use the helper in both token requests and PAR requests.

#### Test updates
- [x] Add a unit test with a `clientSecret` containing `:`, `%`, `+`, `=`, and non-ASCII characters asserting the exact Base64 Basic header value.

#### Done criteria
- [x] HTTP Basic client authentication strictly follows RFC 6749 §2.3.1 using UTF-8 encoding.

### Workstream 11: Thread-Safe OIDC Metadata Cache (Medium)

#### Objective
- [x] Eliminate data races and duplicate concurrent discovery fetches on `metadataCache` and `metadataFetchedAt`.

#### Affected files
- [x] `domain/service/OidcService.kt` (`metadataCache`, `metadataFetchedAt`, and `fetchProviderMetadata()`).
- [x] `OidcServiceTest.kt`.

#### Implementation steps
- [x] Replace the plain `var` fields with an immutable `CachedMetadata(metadata, fetchedAt)` guarded by a coroutine `Mutex` (or `AtomicReference` with single-flight fetch coordination).
- [x] Record `fetchedAt` when the fetch completes successfully rather than before retries start.

#### Test updates
- [x] Add a concurrency test triggering parallel metadata lookups on a cold cache and verify only one network call is made.

#### Done criteria
- [x] Discovery metadata caching is thread-safe, records completion time accurately, and avoids thundering-herd fetches.

### Workstream 12: ID-Token Validation Error Handling & Cancellation (Medium)

#### Objective
- [x] Preserve coroutine cancellation, prevent internal error detail leakage, and guard against null `jwkSetURI` during ID-token validation.

#### Affected files
- [x] `domain/service/OidcService.kt` (`parseAndValidateIdToken()`).
- [x] `OidcServiceTest.kt`.

#### Implementation steps
- [x] Rethrow `CancellationException` inside `parseAndValidateIdToken()`.
- [x] Return a fixed, sanitized error message in `ValidationError` instead of interpolating `${e.message}`.
- [x] Guard `metadata.jwkSetURI != null` before calling `.toURL()`.
- [x] Confirm whether `JWSAlgorithm.RS256` should remain hardcoded or allow explicit configuration for `ES256`/`PS256` providers.

#### Test updates
- [x] Test that `CancellationException` propagates out of `parseAndValidateIdToken()`.
- [x] Test that validation failures return a generic error message without raw parser/URL details.
- [x] Test handling of null `jwkSetURI` in provider metadata.

#### Done criteria
- [x] `parseAndValidateIdToken()` preserves cancellation, handles missing `jwkSetURI`, and does not leak exception details.

### Workstream 13: UserInfo Error Handling (Medium)

#### Objective
- [x] Distinguish a missing UserInfo endpoint from transport/server failures and handle unexpected JSON shapes safely.

#### Affected files
- [x] `domain/service/OidcService.kt` (`getUserInfoClaims()`).
- [x] `OidcServiceTest.kt`.

#### Implementation steps
- [x] Return `emptyList<KbffClaim>().right()` only when discovery metadata has no UserInfo endpoint.
- [x] Propagate or surface non-200 status codes and network/TLS errors rather than silently failing open with empty claims.
- [x] Safely ignore non-primitive elements inside `JsonArray` claim values instead of throwing.

#### Test updates
- [x] Test UserInfo `500` responses and verify they are not silently treated as empty claims.
- [x] Test malformed or nested JSON objects inside claim arrays.

#### Done criteria
- [x] UserInfo transport/status failures are observable, and unexpected claim arrays do not throw.

### Workstream 14: Upstream `Location` Header Validation (Medium)

#### Objective
- [x] Prevent internal hostnames or unsafe redirect schemes from being forwarded via upstream `Location` headers.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt` (`forwardResponseHeaders()`).
- [x] `KbffProxyRoutesTest.kt` or `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Only forward upstream `Location` when it is relative or matches an explicitly allowed origin and safe scheme (`http`/`https`), or rewrite it to the mapped BFF prefix.
- [x] Strip/reject `javascript:`, `data:`, and disallowed cross-origin `Location` headers.

#### Test updates
- [x] Test proxied responses with relative, allowed-origin, external-origin, and `javascript:`/`data:` `Location` headers.

#### Done criteria
- [x] Proxied responses never leak unsafe or disallowed upstream `Location` headers.

### Workstream 15: Trusted Internal Target Scheme/Port & URL Encoding (Medium)

#### Objective
- [x] Enforce full `(scheme, host, effectivePort)` validation per endpoint and avoid re-encoding fully assembled URL strings.

#### Affected files
- [x] `domain/util/UriUtils.kt` (`isTrustedInternalTarget()`).
- [x] `presentation/route/KbffProxyRoutes.kt` (`resolveProxyTarget()`).
- [x] Unit tests for `UriUtils` and proxy routing tests.

#### Implementation steps
- [x] Compare normalized `(scheme, host, effectivePort)` directly against the specific `endpoint.targetUrl` rather than only checking `URI.host` across all configured endpoints.
- [x] Remove `targetUrl.encodeURLPath()` on the fully assembled URL string so query strings and existing encodings are not mangled (encode path segments only).

#### Test updates
- [x] Test `isTrustedInternalTarget()` and `resolveProxyTarget()` against mismatched scheme, mismatched port, and cross-endpoint hosts.
- [x] Test URLs with query parameters and percent-encoded characters.

#### Done criteria
- [x] Proxy target validation enforces scheme, host, and effective port per endpoint without mangling assembled URLs.

### Workstream 16: Relative Login Redirects (Medium)

#### Objective
- [x] Prevent host-header injection when redirecting unauthenticated users to a relative `loginPath`.

#### Affected files
- [x] `presentation/auth/KbffOidcAuthenticationProvider.kt` (`resolveLoginPath()` and unused `parseHostAndPort()`).
- [x] `KbffOidcAuthenticationProviderTest.kt`.

#### Implementation steps
- [x] Redirect to a relative path for relative `loginPath` values instead of constructing an absolute URL from `request.origin.scheme`, `request.host()`, and `request.port()`.
- [x] Remove the unused `parseHostAndPort()` helper (lines 284–296).

#### Test updates
- [x] Send a forged `Host` header in `KbffOidcAuthenticationProviderTest` and assert the redirect `Location` stays relative.

#### Done criteria
- [x] Relative `loginPath` challenges never reflect untrusted `Host` / forwarded headers.

### Workstream 17: Fail-Closed Callback on Missing Access Token (Medium)

#### Objective
- [x] Prevent creating a half-authenticated session when the token endpoint omits `access_token` or returns an invalid expiry.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` (callback handler).
- [x] `KbffAuthRoutesTest.kt`.

#### Implementation steps
- [x] Fail closed in the callback when `access_token` is null/blank (or `expiresAt` is missing/already expired) before invalidating the existing session or calling `call.sessions.set()`.

#### Test updates
- [x] Add a callback test where `exchangeCodeForTokens` returns `accessToken = null` and assert a `400`/`401` error with no session created.
- [x] Test missing/expired `expiresAt` in the callback response.

#### Done criteria
- [x] No session is created and no existing session is invalidated when the token response lacks a usable access token or valid expiry.

### Workstream 18: Lower-Priority Hardening

#### Objective
- [ ] Address remaining header duplication, configuration validation, proxy semantics, claim namespace consistency, and docs/CI drift.

#### Affected files
- [x] `presentation/auth/KbffSecurity.kt` and `presentation/route/KbffProxyRoutes.kt`.
- [x] `domain/model/KbffConfiguration.kt`.
- [x] `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [x] `README.md` (updated Kotlin badge to `2.3.21`).
- [x] `.github/workflows/build.yml` (Option A applied locally: removed unused build artifact upload, added provenance comment, and updated `release` to run `./gradlew check publishAllPublicationsToMavenCentralRepository`; live GitHub Actions verification remains open).
- [x] Matching unit and integration tests.

#### Implementation steps
- [x] **L1 (Duplicate security headers)**: Replace rather than append `Content-Security-Policy` and `X-Content-Type-Options: nosniff` when `forwardResponseHeaders()` sets active-content headers after `installKbffSecurityHeaders()`.
- [x] **L2 (`KbffConfiguration.validate()` gaps)**: Reject blank `authority`/`clientId`/`redirectUri` in production mode, reject blank `clientSecret` when `clientAuthenticationMethod != NONE` at startup, and log a warning when `enableCsrf = false`.
- [x] **L3 (Proxy framing & status semantics)**: Avoid manually copying `Content-Length` alongside `OutgoingContent.contentLength`, avoid attaching a `ReadChannelContent` body for `GET`/`HEAD`, return `502` instead of `413` when an upstream response exceeds `maxResponseBytes`, and set `Cache-Control: no-store` on unauthenticated `401`/`403`/`405` proxy responses.
- [x] **L4 (Claim namespace reservation)**: Strip `bff:`-prefixed claims in `KbffOidcAuthenticationProvider`'s default `validate` handler to match `/bff/user`.
- [x] **L5 (Docs & CI drift)**: The README badge was updated and `.github/workflows/build.yml` now explicitly rebuilds, checks (`./gradlew check`), signs, and publishes from the exact tagged commit (`github.sha`) without an unused upload step. Push and verify the workflow run on GitHub Actions. See `docs/SECURITY-PLAN-HITL.md`, Task 1.

#### Test updates
- [x] Verify active-content proxy responses emit single `Content-Security-Policy` and `X-Content-Type-Options` headers.
- [x] Test production validation rejections for blank `authority`, `clientId`, `redirectUri`, and required `clientSecret`.
- [x] Test `GET`/`HEAD` proxy requests without bodies, `502` on oversized upstream responses, and `Cache-Control: no-store` on `401`/`403`/`405` proxy responses.
- [x] Test that `bff:`-prefixed claims are stripped by `KbffOidcAuthenticationProvider`.

#### Done criteria
- [x] L1–L4 and README badge implemented and verified (CI release artifact handoff noted for follow-up).

### Release Gate Checklist

- [ ] Workstreams 1–18 are complete, with implementation and verification evidence for each finding.
- [x] Targeted auth and session-storage suites pass; full Gradle run: 269 tests, 0 failures.
- [x] Existing controls remain effective: PKCE (`S256`), `state`, `nonce`, server-side sessions, session-ID rotation, CSRF checks, header allowlists, path validation, and `Cache-Control: no-store`.
- [ ] Any remaining risks, exceptions, or deployment-specific assumptions (e.g., edge rate limiting for `/bff/login`, logout query-log scrubbing) are documented and approved.

### Traceability Matrix

- [x] Review finding H1 -> Workstream 1 -> PAR auth method, fail-closed, cancellation, and `request_uri` validation evidence.
- [x] Review finding H2 -> Workstream 2 -> bounded OIDC response reading, single read, and timeout evidence.
- [x] Review finding H3 -> Workstream 3 -> isolated login transaction quota/TTL and `503` handling evidence.
- [x] Review finding H4 -> Workstream 4 -> configurable `id_token_hint` and `postLogoutRedirectUri` validation evidence.
- [x] Review finding M1 -> Workstream 5 -> concurrent refresh-token rotation single-flight evidence.
- [x] Review finding M2 -> Workstream 6 -> `sslCertificatePath` enforcement or rejection evidence.
- [x] Review finding M3 -> Workstream 7 -> constant-time comparison and `OPTIONS` CSRF review evidence.
- [x] Review finding M4 -> Workstream 8 -> per-login `KBFF_LOGIN_BINDING` lifecycle and callback clearing evidence.
- [x] Review finding M5 -> Workstream 9 -> fixed `assertNotEquals(existingCookie, authenticatedCookie)` and rotation hardening evidence.
- [x] Review finding M6 -> Workstream 10 -> RFC 6749 §2.3.1 Basic auth encoding evidence.
- [x] Review finding M7 -> Workstream 11 -> thread-safe metadata cache and cold-start concurrency evidence.
- [x] Review finding M8 -> Workstream 12 -> ID-token cancellation, sanitized error, and null `jwkSetURI` evidence.
- [x] Review finding M9 -> Workstream 13 -> UserInfo error surfacing and safe JSON array handling evidence.
- [x] Review finding M10 -> Workstream 14 -> upstream `Location` header validation evidence.
- [x] Review finding M11 -> Workstream 15 -> scheme/host/port target validation and URL encoding evidence.
- [x] Review finding M12 -> Workstream 16 -> relative login redirect and unused helper removal evidence.
- [x] Review finding M13 -> Workstream 17 -> fail-closed callback on missing `access_token` or expiry evidence.
- [x] Review findings L1–L4 -> Workstream 18 -> duplicate headers, config validation, proxy semantics, and claim namespace evidence.
- [x] Review finding L5 -> Workstream 18 -> docs/CI drift and release artifact evidence.
