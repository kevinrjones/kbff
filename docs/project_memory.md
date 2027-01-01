### Security Review Fixes M1, L1, and L2

- **Date completed:** 2027-01-01 09:13 local time
- **What shipped:** Bounded pending logins with fair per-client replacement, configurable limits and lifetime, IPv6 `/64` client buckets, and explicit production transaction storage and client-key resolver requirements. Expired in-memory revocation tombstones after the longer of configured retention and absolute session lifetime. Added default-on proxy Fetch Metadata rejection for cross-site and navigation requests. Updated the README and security regression tests.
- **Key decisions:** Keep missing Fetch Metadata compatible with existing configured CSRF behavior. Preserve revoked-ID protection until no session can remain valid. Keep local admission and capacity limits explicitly process-local; shared deployments still need host-provided distributed storage and coordination.
- **Gotchas:** The client-key resolver must use trusted client-address data behind a reverse proxy. Host-provided distributed stores and coordinators must apply their own shared pending-capacity controls. A process restart still loses in-memory sessions, transactions, and tombstones.
- **Test coverage:** `./gradlew test --offline` passed. Tests cover unrelated-client login admission and invalidation of displaced transactions, IPv6 `/64` grouping, retention and absolute-lifetime boundaries including clock rollback, production input requirements, and cross-site/navigation proxy requests with same-origin and missing-header cases.
- **Complexity:** `lizard` checked the four changed production Kotlin files; 100 functions averaged cyclomatic complexity 3.5 with no threshold warnings. No complexity reduction was needed.

### Documentation Refresh: Production Deployment Guidance

- **Date completed:** 2026-12-31 15:37 local time
- **What shipped:** Updated the README and KBFF user guide with version-source guidance, the single-process production option, its limits, TLS boundaries, and startup-error remedies. Replaced outdated implementation guidance in the BFF explainer with current behavior and links to the user guide.
- **Key decisions:** Kept `allowSingleInstanceProduction` explicit and default-off; shared multi-process coordination remains a host responsibility. The user guide is the canonical integration reference, and examples use a Maven Central version placeholder instead of claiming an unreleased artifact is available.
- **Gotchas:** In-memory sessions and pending logins are lost at restart; revocation tombstones remain until process exit and bounded capacity fails closed. Documentation checks do not verify the user's VPS, DNS, proxy routing, or TLS trust.
- **Test coverage:** Documentation-only. Checked the affected API guidance against source and validated local Markdown links and whitespace; no application tests or complexity check were run.

### Single-Instance Production with In-Memory State

- **Date completed:** 2026-12-31 14:36 local time
- **What shipped:** Added the default-off `allowSingleInstanceProduction` option to `kbffAuthRoutes`. It allows KBFF's built-in local coordinator only with revocation-tracking in-memory sessions and in-memory login transactions. Updated the README and user guide with setup and deployment limits.
- **Key decisions:** Kept shared, linearizable coordination as the production default. Kept secure-cookie, HTTPS, and other production checks unchanged. Log an explicit warning when the single-process mode is enabled.
- **Gotchas:** Run exactly one application process and do not overlap old and new processes during deployment. A restart loses sessions and pending logins; session and revocation capacity limits still fail closed. The ACS Web host must upgrade KBFF and pass `allowSingleInstanceProduction = true` to `kbffAuthRoutes`.
- **Test coverage:** `SingleInstanceProductionTest` covers production startup, explicit opt-in, required store types, revocation tracking, and logout racing an in-flight callback. `KbffAuthRoutesTest` and `SessionTest` passed, including existing production-cookie rejection tests.
- **Complexity:** `lizard -l kotlin -w src/main/kotlin/com/knowledgespike/feature/kbff` and `git diff --check` passed with no findings.

### ACS Web Production Session Cookie

- **Date completed:** 2026-12-31 14:07 local time
- **What shipped:** Updated ACS Web session setup to use `__Host-kbff_session` in production and keep `kbff_session` in development. Production cookies are session-scoped. Added a regression that runs KBFF's production cookie validation and checks both the emitted production attributes and development behavior.
- **Key decisions:** Kept KBFF's production validation intact. Set the production cookie max age to `null` so Ktor does not use its seven-day default, and do not accept the previous unprefixed cookie as a production session.
- **Gotchas:** Existing browser sessions under `kbff_session` will not carry over; users must sign in again after deployment. Rebuild and deploy the ACS Web image. The separate production login-coordinator guard still requires a shared, linearizable host implementation.
- **Test coverage:** ACS Web `SessionConfigurationTest` passed for production and development. KBFF `SessionTest` and `KbffAuthRoutesTest` passed.
- **Complexity:** `lizard -l kotlin -w` on the changed ACS Web session configuration reported no threshold violations.

### Beta ACS Web HTTPS Proxy Target

- **Date completed:** 2026-12-31 13:53 local time
- **What shipped:** Updated beta Compose `ACS_API_BASE_URL` and `API_BASE_URL` to use the HTTPS `stats-api-beta.knowledgespike.cricket` hostname, which nginx routes to `acs-api:5004`. Added production validation coverage for rejecting the Docker HTTP target and accepting the HTTPS target. Clarified the production TLS boundary in the README.
- **Key decisions:** Kept KBFF's production HTTPS-only proxy validation. A public HTTPS URL is required for this beta deployment because the Docker-internal API URL uses HTTP.
- **Gotchas:** The ACS Web container must resolve the public API hostname and trust its HTTPS certificate. Compose validation does not test DNS, Cloudflare routing, or the container's TLS trust. The separate production login-coordinator guard still requires a shared, linearizable host implementation; this URL change does not bypass or solve that requirement.
- **Test coverage:** The `AcsBetaProxyRegressionTest` and `KbffConfigurationSecurityTest` Gradle tests passed. `docker compose ... config --quiet` resolved the beta Compose file. `lizard -l kotlin -w src/main/kotlin/com/knowledgespike/feature/kbff` reported no threshold violations.
- **Complexity:** No production code changed; `lizard` reported no threshold violations in the KBFF production package.

### OIDC Logout Configuration Guide

- **Date completed:** 2026-12-29 16:03 local time
- **What shipped:** Updated the README and user guide with steps to register `postLogoutRedirectUri`, enable `includeIdTokenHintInLogout` when required, and follow the logout URL returned by KBFF.
- **Key decisions:** Kept the ID-token hint disabled by default. Explained that the identity provider controls confirmation and final navigation.
- **Gotchas:** The ID-token hint is in a URL query string and may appear in browser code, browser history, and logs. A missing logout endpoint uses local-only logout; metadata or URI errors clear the local session and return an error.
- **Test coverage:** Documentation-only. Checked the instructions against `OidcService.getLogoutUrl` and `POST /bff/logout`; `git diff --check` passed.
- **Complexity:** No application code changed; no complexity check was needed.

### Gradle 9.9.4 Verification Metadata

- **Date completed:** 2026-12-29 15:22 local time
- **What shipped:** Added eight SHA-256 entries for Kotlin Gradle plugin variants and Kotlin 2.4.21 dependencies required by Gradle 9.9.4; updated the wrapper checksum security test and README's Gradle version note.
- **Key decisions:** Kept strict dependency verification enabled and added only exact artifact records. Compared cached artifact hashes with fresh HTTPS downloads from Maven Central; the wrapper checksum matches Gradle's published checksum.
- **Gotchas:** Maven Central did not expose checksum sidecars for these files, so the artifact comparison confirms download consistency but is not an independent publisher signature check.
- **Test coverage:** `./gradlew --dependency-verification=strict test --tests 'com.knowledgespike.feature.kbff.domain.model.BuildSecurityPolicyTest'` passed. `./gradlew --dependency-verification=strict build --rerun-tasks` passed with all 317 tests.
- **Complexity:** No application code changed, so no additional complexity refactor was needed.

### Strict Gradle Checksum Verification

- **Date:** 2026-12-29 13:48 local time
- **What shipped:** Added SHA-256 verification records for two missing build classpath POMs and six additional artifacts discovered during a clean-cache test build.
- **Key decisions:** Verified each new checksum against its Maven Central sidecar. Kept strict dependency verification enabled and did not change dependency versions or add broad trust rules.
- **Gotchas:** The normal local Gradle cache hid the original failure. A clean Gradle user home reproduced it and exposed additional unverified test dependencies.
- **Test coverage:** The clean-cache `./gradlew --dependency-verification=strict build --rerun-tasks` run passed, including compilation and tests. The README already documents strict dependency verification and checksum review; no README change was needed.
- **Complexity:** No application code changed, so no complexity check was run.

### Security Plan 8 Remediations (Deployment Gates Open)

- **Date:** 2026-12-29 10:40 UTC
- **What shipped:** Added an injectable login-coordination contract with a production startup guard; recorded parent revocations before delayed login registration; expired login bindings independently and capped pending bindings per browser; retained in-memory session revocations until process exit and failed closed at capacity; enforced ID-token audience, `azp`, and `nbf` policy; acquired proxy concurrency permits before refresh; requested identity encoding and rejected encoded upstream responses; fixed refresh regression tests and updated user documentation; enabled Gradle dependency locking and strict SHA-256 verification.
- **Key decisions:** Production hosts must provide a truthful shared, linearizable login coordinator. The default coordinator remains process-local and is not accepted in production. Additional ID-token audiences require explicit configuration; multi-audience tokens must identify this client in `azp`. Future `nbf` is allowed up to 60 seconds. Proxy concurrency limits apply per route installation.
- **Gotchas:** No distributed coordinator or production session store exists in this repository. A host-injected HTTP engine can still disable DNS hostname checks; HTTPS IP-literal provider URLs are rejected, but every deployed engine needs verification. The in-memory store stops accepting new sessions and revocations when its permanent tombstone limit is reached. Real browser and host deployment checks remain open.
- **Test coverage:** Strict `./gradlew --dependency-verification=strict --write-locks check` passed. Tests cover pre-registration parent revocation, two route installations sharing logout coordination, independent binding expiry, tombstone capacity and delayed writes, ID-token audiences/`azp`/`nbf` on login and refresh, per-principal and global refresh limits, identity-only proxy responses, and refresh failures that reach the token endpoint. A temporary checksum mismatch was rejected during compilation and the trusted checksum was restored. OSV returned no advisories for 213 unique locked Maven coordinates.
- **Complexity:** `lizard -l kotlin -w src/main/kotlin/com/knowledgespike/feature/kbff` reported no threshold violations.
- **Open work:** Run the two-instance and restart tests with the host's real shared coordinator and session store; verify the deployed OIDC engine, provider, ingress, and browser behavior; review aggregate refresh limits across all instances.

### Security Plan 7 Complete (Workstreams 1–16 Closed)

- **Date:** 2026-12-29 09:30 GMT
- **What shipped:** Completed all 16 workstreams (`HIGH-1` through `LOW-5`) in `docs/SECURITY-PLAN-7.md`: synchronized `SessionRefreshCoordinator` with epoch-based logout invalidation and server-side transport-ID isolation; coordinated single-instance concurrent SPA refreshes (`GET`/`POST` proxy, `/bff/user`, `kbffOidc`), multi-instance refresh-claim contention (`503` without clearing cookies), conditional post-refresh `sessions.set` bridging, and expired access-token refresh; hardened login admission, parent-session bounds (`<= 128`), `returnUrl` bounds (`<= 2048`), dot-segment/`//` rejection, and coordinator rollback; closed re-auth/logout refresh-commit races and pre-write tombstones; stripped `UserInfo` protocol/auth-context claims and JSON `null` coercions; enforced canonical uppercase proxy HTTP methods, `/bff/user` Fetch-Metadata guards + `nosniff`, standalone cookie validation, `kbffOidc(name, kbffConfig)` CSRF sync, multi-cookie `SessionId` isolation, per-principal (`sub`) proxy concurrency quotas, `X509ExtendedTrustManager` SAN verification + `sslTrustAll` deprecation/fail-fast, OAuth/OIDC `Bearer` `token_type` + duplicate callback parameter checks, `1xx`/`204`/`205`/`304`/`HEAD` framing, atomic pre-request JWKS throttling, security-header/reserved-path/duplicate-CSRF validation, `clientSecret` JSON redaction, mandatory non-local GPG signing, catalog `version.ref`, bounded production cookie `Max-Age`, and `.gitignore` secret rules.
- **Key decisions:** Isolate refresh cache and per-session concurrency by `(transportId, sessionId)` resolved directly from `KbffSession`'s `SessionTransport`; suppress Ktor's `BeforeSend` cookie clear while a refresh claim is active; disallow root `/` and reserved `/bff` or callback proxy prefixes; require `cookie.maxAgeInSeconds` to be `null`/`0` or `<= 28800` in production; fail fast on `oidc.sslTrustAll = true` in all modes and on non-local Gradle publish tasks without GPG credentials.
- **Gotchas:** Production `cookie<KbffSession>` blocks must now explicitly set `cookie.maxAgeInSeconds = 0` (or `<= 28800`) instead of relying on Ktor's 7-day default (`604800`). `endpoint("/", ...)` and `/bff*` proxy prefixes are now rejected at validation. Ktor's pure-Kotlin `CIO` TLS engine invokes only 2-argument `checkServerTrusted(chain, authType)` without a JSSE `SSLEngine` for IP literals; prefer a JSSE-backed OIDC `HttpClient` engine separate from `kbffProxyRoutes`. Login binding and rate-limit state remain process-local; reverse-proxy deployments must configure `useLastProxy()` or `skipKnownProxies(...)` rather than trusting leftmost `X-Forwarded-For`.
- **Test coverage:** `./gradlew check` passed with 0 failures across `KbffProxyRoutesTest`, `KbffProxySecurityIntegrationTest` (real Netty HTTP/1.1 raw lowercase methods, `101`/`204`/`205`/`304`, and headless Chrome), `KbffAuthRoutesTest`, `KbffOidcAuthenticationProviderTest`, `InMemoryKbffSessionStorageTest`, `OidcServiceTest`, `OidcServiceIdTokenValidationTest`, `SecurityUtilsTest`, `UriUtilsTest`, `KbffConfigurationSecurityTest`, `BuildSecurityPolicyTest`, and `SessionTest`, plus dry-run verification of `publishLocal` and fail-fast `publishAllPublicationsToMavenCentralRepository`.
- **Complexity:** `lizard -l kotlin -w src/main/kotlin/com/knowledgespike/feature/kbff` initially flagged four functions in `KbffProxyRoutes.kt`; refactored into `ProxyRuntime`, `resolveActiveProxySession`, `handleProxyExecutionFailure`, `executeClaimedRefresh`, `evaluateRefreshSnapshot`, and `rewriteUpstreamLocationPath`, reducing warnings to zero (`exit code 0`).

### Claimed-Session Logout Fix (Shared Store Work Open)

- **Date:** 2026-12-27 16:32 GMT
- **What shipped:** Logout now reads a claimed session only through the registered Ktor provider's transport and serializer, checks CSRF, and conditionally revokes the exact active claim. It rejects a provider/storage mismatch and does not report success after stale-claim or storage failures.
- **Key decisions:** Keep claimed-session data out of ordinary reads. Require the exact same storage instance in the Ktor provider and `kbffAuthRoutes`; a stale snapshot cannot revoke a committed refresh.
- **Gotchas:** The proxy still does not use refresh claims. The in-memory implementation is process-local; shared-store, multiple-instance, restart, and general Ktor response-time-write coordination remain unverified.
- **Test coverage:** Missing and incorrect CSRF, both original logout regressions, transformed cookie transport, mismatched store, invalidation failure, and stale snapshots. `./gradlew test --tests '*KbffAuthRoutesTest' --tests '*InMemoryKbffSessionStorageTest'` passed; `./gradlew test` passed with 232 tests and 0 failures.
- **Complexity:** `lizard` found no threshold violations in the affected production files; no complexity reduction was needed.

### Security Handoff Instructions Clarified (Open)

- **Date:** 2026-12-27 15:50 local time
- **What shipped:** Expanded `docs/SECURITY-PLAN-HITL.md` with plain-language definitions and ordered procedures for callback races, session cookies, CSRF, browser isolation, OIDC transport, capacity, and release checks.
- **Key decisions:** State clearly that the repository includes only the process-local `InMemoryKbffSessionStorage`; `KbffSessionStorage` is an interface, and a production adapter must be supplied and tested by the host.
- **Gotchas:** The login-transaction store and login-binding coordinator are process-local by default too. A host-provided shared session store alone does not establish restart or multi-instance safety.
- **Test coverage:** Documentation-only; no application tests run. `git diff --check` and the Markdown section/local-link check passed. The guide contains no Markdown links and all sections A–H are present.

### Security Plan Handoff (Open)

- **Date:** 2026-12-27 15:36 local time
- **What shipped:** Added `docs/SECURITY-PLAN-HITL.md` with actions and evidence for the unchecked security-plan items.
- **Key decisions:** Keep release gates open; map overlapping plan items to shared checks and correct contradictory Plan 3 statuses.
- **Gotchas:** Two logout-during-refresh tests remain uncommitted and failing. The release workflow has no artifact-download step, despite the older plan's wording.
- **Test coverage:** Documentation-only handoff. The last full suite ran 225 tests with two failures; no deployment tests were available.

### Security Plan Verification (Incomplete)

- **Date:** 2026-12-27 08:34 GMT
- **Result:** The full Gradle suite ran 225 tests; two new logout-during-refresh tests failed.
- **Open work:** Shared refresh integration, revocation capacity, deployment TLS and browser checks, host CSRF and headers, and production-store verification remain incomplete.
- **Decision:** Keep the failing regressions visible and do not claim the release gate is complete.

### JWKS Same-Key-ID Rotation (Deployment Verification Open)

- **Date:** 2026-12-27 08:31 GMT
- **What shipped:** Signature failures can trigger a rate-limited JWKS refresh and fully validated retry.
- **Key decisions:** Limit outbound JWKS requests per service instance; keep validation fail-closed.
- **Gotchas:** Concurrent rotation attempts can temporarily fail; removed keys can remain cached, and blocking connections can outlive cancellation.
- **Test coverage:** Same-key-ID rotation, invalid signatures, concurrent failures, and focused OIDC suites. Two unrelated logout regressions remain failing.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Refresh Claim and Logout Regression (Open)

- **Date:** 2026-12-27 08:28 GMT
- **Finding:** Logout cannot reliably revoke a session while an opt-in refresh claim hides it from Ktor.
- **Decision:** Do not use the claim operations with the current Ktor logout flow until verified request-bound session access is designed.
- **Test coverage:** Two route reproductions remain failing: logout with CSRF disabled leaves the claim committable; logout with CSRF enabled is rejected.

### Delayed Callback Regression (Network Verification Open)

- **Date:** 2026-12-27 08:24 GMT
- **What shipped:** Added an in-flight logout test that holds a committed callback response for 31 seconds before delivering its cookie.
- **Key decisions:** Verify the old 30-second expiry by temporarily restoring it and confirming the test fails.
- **Gotchas:** The test uses Ktor's in-memory transport; real intermediaries and shared-instance revocation remain unverified.
- **Test coverage:** Delayed callback cookie, logout ordering, old retention mutation, and the full Gradle suite.
- **Complexity:** No production logic changed; no new complexity refactor was needed.

### Security Header Policy (Host Ownership Open)

- **Date:** 2026-12-27 08:19 GMT
- **What shipped:** Configured CSP is added alongside existing policies; visible frame restrictions get equivalent CSP framing constraints.
- **Key decisions:** Preserve restrictive sandbox policies rather than replacing them.
- **Gotchas:** Other headers remain defaults; later host components or reverse proxies can change final values. Upstream CSP is not forwarded by the proxy.
- **Test coverage:** Weak, missing, and stricter CSP; framing restrictions, errors, sandbox responses, and the full Gradle suite.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Proxy Browser Isolation Check (Deployment Verification Open)

- **Date:** 2026-12-27 08:15 GMT
- **What shipped:** Added a local headless Chrome check against the real proxy and upstream.
- **Key decisions:** Verify attachment, binary type, sandbox, and a working script-execution control.
- **Gotchas:** The test skips without macOS Chrome; other browsers and deployed headers remain unverified.
- **Test coverage:** HTML, SVG, XML, XSL, and multipart responses in Chrome 159; full Gradle suite.
- **Complexity:** No production logic changed; no new complexity refactor was needed.

### Refresh Storage Primitives (Integration Open)

- **Date:** 2026-12-27 08:15 GMT
- **What shipped:** Added an opt-in refresh claim and conditional-update contract with a process-local test implementation.
- **Key decisions:** Claims fail closed on uncertain outcomes; stale unversioned writes are rejected for protected records.
- **Gotchas:** The proxy does not use the contract. Ktor and host writes still need coordinated integration, and the in-memory store is not durable.
- **Test coverage:** Two in-memory coordinators, cancellation, logout, rotation, stale writes, expiry, and the full Gradle suite.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Runtime Dependency Alignment (Host Scan Open)

- **Date:** 2026-12-27 08:07 GMT
- **What shipped:** The Ktor BOM aligns transitive modules with the catalog version.
- **Key decisions:** Keep Ktor and Netty BOM versions in the version catalog.
- **Gotchas:** The consuming application's dependency graph still requires a separate scan.
- **Test coverage:** Full Gradle suite and `dependencyInsight`; OSV returned no matches for 128 extracted runtime coordinates.
- **Complexity:** No application logic changed; no new complexity refactor was needed.

### Automatic CSRF Guard (Host Integration Open)

- **Date:** 2026-12-27 08:03 GMT
- **What shipped:** `kbffAuthRoutes` installs the application-level session CSRF guard and rejects conflicting guard configuration.
- **Key decisions:** Explicit repeated installation with the same settings is idempotent; rejected responses retain `no-store`.
- **Gotchas:** Provider-only integrations and other session types still require host protection. Hosts must verify safe methods are read-only.
- **Test coverage:** Automatic installation, missing and valid tokens, conflicting settings, logout, authentication, and proxy tests.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### OIDC Transport Trust (Injected Engine Open)

- **Date:** 2026-12-27 07:59 GMT
- **What shipped:** JWKS uses explicit certificate and hostname verification that does not inherit permissive JVM-wide HTTPS defaults.
- **Key decisions:** The host remains responsible for the injected engine's certificate and hostname policy.
- **Gotchas:** A custom chain-only CIO trust manager accepted a hostname mismatch. Default CIO behavior and the deployed engine remain unverified.
- **Test coverage:** Real private-CA, untrusted-CA, and hostname-mismatch handshakes for JWKS and injected CIO discovery; full Gradle suite.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Shared Refresh Coordination (Open)

- **Date:** 2026-12-27 07:55 GMT
- **Decision:** Do not claim shared refresh safety without atomic storage coordination and conditional writes across every session mutation.
- **Gotchas:** Ktor can persist stale call-local snapshots after route handling. Session affinity does not cover rebalancing or restart.
- **Verification:** Static inspection of the proxy and session-storage interfaces; no shared production store was available.

### Login Parent-Session Revocation (Shared Coordination Open)

- **Date:** 2026-12-27 07:55 GMT
- **What shipped:** Pending login generations link to the existing transport session and are revoked by logout even without the new browser cookie.
- **Key decisions:** Parent tracking is bounded and fails closed on overflow.
- **Gotchas:** Coordination remains process-local and does not survive restart; revocation failures and real delayed response delivery need verification.
- **Test coverage:** Delayed-cookie logout race, committed session revocation, late registration, parent overflow, expiry, and auth routes.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Login Admission (Revocation Capacity Open)

- **Date:** 2026-12-27 07:51 GMT
- **What shipped:** Login starts are limited per observed remote address before transaction allocation.
- **Key decisions:** Use a bounded fixed-window table; keep revocation overflow fail-closed.
- **Gotchas:** Reverse proxies can cause users to share a limit. Ingress rate limiting and a replacement for the revocation blackout remain open.
- **Test coverage:** Login route admission, multiple client addresses, capacity, expiry, recovery, and in-memory storage tests.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### JWKS Availability (Deployment Verification Open)

- **Date:** 2026-12-27 07:49 GMT
- **What shipped:** Bounded, cancellable validation workers and a reusable JWKS cache.
- **Key decisions:** Cache keys for up to five minutes and rate-limit new-key refreshes.
- **Gotchas:** Blocking connections may outlive cancellation; same-key-ID rotation and key removal can be delayed by cache expiry.
- **Test coverage:** Concurrent slow responses, queue saturation, timeouts, cancellation, new-key rotation, and invalid signatures. The full Gradle suite passed.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### UserInfo and Session-Test Hardening (Deployment Checks Open)

- **Date completed:** 2026-12-27 07:46 GMT
- **What shipped:** UserInfo requests require a validated expected subject. The value-based-session test uses a valid lifetime.
- **Key decisions:** Reject missing or blank UserInfo subjects before provider requests.
- **Gotchas:** Production headers, stores, cookies, upload budgets, dependencies, and provider logout behavior still need deployment verification.
- **Test coverage:** Full Gradle suite; the session fixture fails when its storage guard is temporarily removed.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Refresh Authentication Time

- **Date completed:** 2026-12-27 07:42 GMT
- **What shipped:** Refresh binds `auth_time` to the original session and preserves it when omitted.
- **Key decisions:** Reject changed, malformed, or unproven replacement times.
- **Gotchas:** Hosts must define a recent-authentication policy and reject missing times when needed.
- **Test coverage:** Signed refresh tokens with unchanged, changed, missing, and previously absent authentication times.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Refresh Token and Session Binding

- **Date completed:** 2026-12-27 07:40 GMT
- **What shipped:** Session refresh rejects mismatched or missing refresh tokens and missing expected identity claims before contacting the provider.
- **Key decisions:** Preserve sessionless refresh as a separate token operation; session identity remains rooted in trusted validated login state.
- **Gotchas:** Sessionless results must not be attached to a session without identity validation.
- **Test coverage:** Mismatched and missing tokens, missing identity, missing replacement ID token, valid signed refresh, and proxy refresh tests.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Proxy Query Collision Rejection

- **Date completed:** 2026-12-27 07:38 GMT
- **What shipped:** Proxy requests reject decoded caller keys that match configured target query keys.
- **Key decisions:** Comparisons are case-sensitive; non-colliding repeated keys remain supported.
- **Gotchas:** Downstream services must enforce authorization and account for their own query normalization.
- **Test coverage:** Real upstream tests cover last-value parsing, encoded collisions, and repeated non-colliding parameters.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### OIDC Configuration Snapshot

- **Date completed:** 2026-12-27 07:34 GMT
- **What shipped:** Each OIDC service validates and retains an isolated configuration snapshot.
- **Key decisions:** A provider or credential change requires a new service; the host manages replacement.
- **Gotchas:** Existing services do not observe later configuration changes.
- **Test coverage:** Cached provider metadata, changed credentials, concurrent old-service requests, and OIDC validation tests.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Credential Diagnostic Redaction

- **Date completed:** 2026-12-27 07:33 GMT
- **What shipped:** Session and principal string representations omit tokens, identifiers, and claims.
- **Key decisions:** Retain only timestamps and claim counts for diagnostics.
- **Gotchas:** Individual `KbffClaim` values are not redacted.
- **Test coverage:** Sentinel, empty-value, serialization, authentication, and session tests.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Login Coordinator Follow-up (Open)

- **Date:** 2026-12-27 07:29 GMT
- **What shipped:** Fixed revoked binding reference counts and synchronized coordinator state updates.
- **Key decisions:** Keep the first-cookie race and cross-instance revocation as open release issues.
- **Gotchas:** Logout cannot identify a pending first login before its generation cookie reaches the browser.
- **Test coverage:** The auth suite includes a revoked-binding expiry regression.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Host CSRF Guard (Integration In Progress)

- **Date:** 2026-12-27 07:28 GMT
- **What shipped:** Added an application-level CSRF guard and a default check in the KBFF authentication provider.
- **Key decisions:** The guard uses the configured session-bound header; safe methods remain exempt.
- **Gotchas:** Hosts must install the guard and protect other session types. Another authentication provider can run first, so provider checks alone are not global.
- **Test coverage:** Host mutations, wrong and correct tokens, direct session routes, provider ordering, proxy, and logout tests.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Proxy Content Isolation (Verification In Progress)

- **Date:** 2026-12-27 07:25 GMT
- **What shipped:** Proxy responses use a safe-type allowlist. Other content is a sandboxed binary download; conflicting host headers reject the upstream body.
- **Key decisions:** Multipart and unknown media types are downloads. A separate content origin remains preferable.
- **Gotchas:** Previously inline content outside the allowlist downloads. Browser inspection was unavailable; supported browsers and deployment headers still need tests.
- **Test coverage:** Proxy tests cover active, multipart, unknown, missing, duplicate, hop-by-hop, and allowed content types, plus conflicting host headers.
- **Complexity:** `lizard` found no threshold violations; no additional refactor was needed.

### Proxy Redirect Boundary Protection

- **Date completed:** 2026-12-27 07:22 GMT
- **What shipped:** Proxy redirects are confined to the configured upstream base and mapped proxy path. Redirects after unsafe methods return `502`.
- **Key decisions:** Reject dot segments and percent-encoded paths in redirect locations. Keep upstream automatic redirects disabled.
- **Gotchas:** Upstreams must not require redirects after mutations. Encoded redirect paths are not supported.
- **Test coverage:** Proxy route tests cover redirect boundaries and unsafe methods. A real redirect-following HTTP client verifies `307` and `308` cannot replay a POST at a host route.
- **Complexity:** `lizard` found one warning. The redirect logic was split; the second check passed without warnings.

### Security Remediation Work (In Progress)

- **Date:** 2026-12-26
- **What shipped:** Added revocation fences to the in-memory session store, isolated proxied XML and active content, documented the production `__Host-BFF_SESSION` cookie, refreshed UserInfo claims on token refresh, streamed bounded OIDC responses, added OIDC deadlines, added proxy method and upload limits, secured upstream redirects, serialized local login callback/logout commits, and upgraded Logback to `1.6.10`.
- **Key decisions:** The in-memory store keeps bounded revocation tombstones and rejects unknown session writes during overflow. OIDC responses are read inside a streaming Ktor response scope. Accepted proxy uploads are buffered only up to the configured cap. Login binding and refresh result coordination are process-local.
- **Gotchas:** Custom `KbffSessionStorage` implementations must prevent stale writes after invalidation. Multi-instance deployments need affinity for the login flow and shared stores with atomic invalidation/consumption. `sslCertificatePath` applies to JWKS only; the host must configure the supplied Ktor engine. Browsers, hosts, ingress rate limits, and production stores were not available for verification.
- **Test coverage:** Full `./gradlew test` passes. Tests cover revoked-ID writes and bounded tombstones, callback/logout ordering, refreshed UserInfo roles and identity mismatch, streamed OIDC response limits, provider and JWKS deadlines, XML isolation headers, redirect backslashes, method rejection, request-size limits, and HTTPS validation reasons.
- **Complexity:** `lizard -l kotlin src/main/kotlin/com/knowledgespike/feature/kbff` completed with no warnings. No further complexity refactor was required.
- **Status:** Workstreams 1–15 have code or documentation progress. Browser, host, shared-store, ingress, and multi-instance release checks remain open. No files were staged or committed.

### Complete KBFF User Guide

- **Date completed:** 2026-12-25 09:17 local
- **What shipped:** Rewrote `docs/KBFF-USER-DOCS.md` as a first-time setup guide with OIDC client registration, Ktor installation, session-store requirements, proxy configuration, endpoint shapes, security behavior, troubleshooting, and Angular and React examples.
- **Key decisions:** Keep browser examples same-origin and keep the CSRF token in memory; label the in-memory session store and HTTP configuration as development-only; link the guide from the README.
- **Gotchas:** Production deployments need a durable shared `KbffSessionStorage` with atomic `consume`, exact provider redirect URI registration, HTTPS, and deployment-specific verification. Framework snippets are integration examples and need application-specific types and routes.
- **Test coverage:** Documentation-only update. Checked examples against current configuration, route, session, and security APIs; no application tests were run.

### Browser-Compatible Provider Logout

- **Date completed:** 2026-12-24 17:20 local
- **What shipped:** `POST /bff/logout` returns a JSON `redirectUrl` when the request explicitly accepts `application/json`. Requests without that header retain the existing redirect response. Logout responses use `Cache-Control: no-store`.
- **Key decision:** The browser performs the CSRF-protected POST, then navigates to the trusted URL supplied by the OIDC service. If no provider logout URL exists, JSON mode returns `/`.
- **Gotchas:** The provider URL may contain an ID-token hint; clients must not log or store it. Provider logout setup errors still clear the local session, while CSRF failures preserve it.
- **Test coverage:** Route tests cover JSON provider navigation, local fallback, cache headers, session invalidation, CSRF rejection, provider setup failure, and legacy redirects.

### Default Proxy GET and HEAD Policy

- **Date completed:** 2026-12-24 17:15 local
- **What shipped:** Proxy endpoints now allow authenticated `GET` and `HEAD` requests by default. `OPTIONS` remains opt-in, and an explicit `safeMethods` set replaces both defaults.
- **Key decision:** `safeMethods = emptySet()` disables both `GET` and `HEAD`; explicit method sets are preserved. Serialized endpoint configurations that omit `safeMethods` now allow both methods.
- **Gotchas:** `HEAD` is CSRF-exempt. Hosts must confirm downstream `HEAD` handlers do not change state; enabling another method with a custom set requires listing `GET` and `HEAD` if both are still needed.
- **Test coverage:** Proxy route tests cover authenticated GET and HEAD forwarding with bearer injection, unauthenticated rejection, default OPTIONS rejection, and explicit opt-out. Configuration tests cover direct construction, DSL defaults, omitted serialization defaults, and explicit sets.

### Default Proxy GET Policy

- **Date completed:** 2026-12-24 16:57 local
- **What shipped:** Proxy endpoints now allow authenticated `GET` requests by default. `HEAD` and `OPTIONS` remain opt-in, and `safeMethods = emptySet()` disables GET.
- **Key decision:** A supplied `safeMethods` set fully replaces the default. Deployments must include `GET` in that set if they enable another safe method and still need GET.
- **Gotchas:** Safe methods do not require the CSRF header. Hosts must confirm downstream GET, HEAD, and OPTIONS operations are read-only. Serialized endpoint configurations that omit `safeMethods` now allow GET.
- **Test coverage:** Proxy route tests cover authenticated default GET with bearer injection, unauthenticated rejection, HEAD/OPTIONS rejection, and explicit GET opt-out. Configuration tests cover direct construction, DSL defaults, and omitted or empty serialized method sets.

### Proxy Credential and Redirect Protection

- **Date completed:** 2026-12-23 17:29:11 GMT
- **What shipped:** The proxy now uses an isolated Ktor client over the supplied HTTP engine. It forwards an explicit request-header allowlist, sets one session bearer token, strips browser and identity headers, and does not follow redirects.
- **Key decision:** Client-level plugins and default request headers are not reused for proxy calls. Engine-level transport settings, including TLS, remain in effect.
- **Gotchas:** Proxy-specific custom headers are not forwarded unless the allowlist is changed. The proxy returns upstream redirect status without following the destination. Custom engines must not add credentials or follow redirects. Client plugins such as `HttpTimeout` do not carry over, so use engine-level timeout limits. The application owns and closes the supplied client. The HTTPS regression creates and removes a self-signed test key with the JDK `keytool`.
- **Test coverage:** Real CIO and Netty requests verify allowed and rejected headers, multiple caller Authorization values, injected client defaults and cookies, Connection-nominated headers, and same-host, cross-host, internal, and HTTPS-to-HTTP redirects.
- **Complexity:** `lizard` found a maximum cyclomatic complexity of 6 in the changed proxy route; no thresholds were exceeded, so no additional complexity refactor was needed.

### Proxy Path Boundary Protection

- **Date completed:** 2026-12-23 21:28:12 GMT
- **What shipped:** Proxy paths now use path-only route parameters. The proxy rejects unsafe path segments and encodes accepted segments separately. Query values stay separate from the path.
- **Key decision:** Reject dot segments, embedded slash or backslash characters, control characters, and residual percent encoding. This blocks ambiguous and double-encoded path syntax before an upstream can normalize it.
- **Gotchas:** Safe encoded characters, such as a space, are accepted after route decoding and encoded again for the upstream. Query parameters named `proxy`, including repeated values, remain query data.
- **Test coverage:** Real HTTP upstream tests cover query/path collisions, repeated query values, normalized traversal, encoded dot segments, encoded separators, double-encoded segments, and valid encoded path data.
- **Complexity:** `lizard` reported maximum cyclomatic complexity 7 in the changed route and no threshold violations or warnings; no complexity refactor was needed.

### Fail-Closed ID-Token Validation

- **Date completed:** 2026-12-23 21:32:47 GMT
- **What shipped:** Initial code exchange now requires a nonblank login nonce and a present, valid ID token. Validation failures return an error before a session is built. The callback rejects a missing nonce and does not establish a session after exchange failure.
- **Key decision:** Validate initial ID tokens with Nimbus against the discovered issuer, configured client ID, RS256 signing keys, token expiry, and stored nonce. For refresh, validate a returned ID token without requiring a new nonce, but reject a present nonce that differs from the original.
- **Gotchas:** If a refresh response omits its ID token or refresh token, KBFF keeps the session's previous ID token, claims, and refresh token. Refresh identity is not yet compared with the original identity, and discovery metadata is not yet bound to the configured issuer; those remain separate workstreams.
- **Test coverage:** Signed JWTs served from a local JWKS endpoint cover valid tokens, missing and malformed tokens, expired tokens, wrong issuer, audience, nonce and signature, absent or blank session nonce, and refresh replacement or omission behavior. Route tests cover missing-nonce rejection and failure without creating an authenticated session.
- **Complexity:** `lizard` found no threshold violations. The changed exchange and refresh functions have cyclomatic complexity 8 and 9; the file maximum is 13 in provider-metadata handling. No refactor was added because all functions remain within the configured limit and that broader cleanup is outside this workstream.

### Reliable Local Logout

- **Date completed:** 2026-12-23 21:40:15 GMT
- **What shipped:** Local server-side sessions are cleared before returning provider logout setup errors. Successful provider logout still redirects, and the previous transport identifier no longer authenticates.
- **Key decision:** Preserve CSRF validation before any logout side effect. A provider failure remains visible as its mapped HTTP error after local logout completes.
- **Gotchas:** The response can report provider failure even though the local session is already gone. GET logout remains supported temporarily; the planned CSRF-protected POST-only contract is Workstream 10.
- **Test coverage:** Auth route tests cover provider metadata failure on GET and POST, invalid POST CSRF preserving the session, and successful POST logout invalidating the old server-side identifier.

### Session Lifetime and Token Expiry

- **Date completed:** 2026-12-23 21:41:30 GMT
- **What shipped:** Server-side sessions expire after 30 minutes idle or 8 hours absolute. Protected authentication rejects missing or expired access-token expiry values; proxy refresh failures clear the local session and never forward the expired bearer.
- **Key decision:** A proxy refresh begins when the access token has 10 seconds or less remaining. Local logout and refresh failure invalidate KBFF state; they do not call the provider's token-revocation endpoint.
- **Gotchas:** Previously stored sessions without the new timestamps are rejected. The timeout values are fixed constants, not per-deployment configuration. An access token already issued can remain usable at an upstream until its own expiry or provider-side revocation.
- **Test coverage:** Auth-provider integration tests cover idle, absolute, and token expiry. Proxy route tests cover successful refresh and verify a failed refresh does not reach upstream. Workstream 1 tests cover identifier rotation and old-ID invalidation.

### Authenticated Response Cache Policy

- **Date completed:** 2026-12-23 21:52 GMT
- **What shipped:** Authenticated proxy and `/bff/user` responses now use `Cache-Control: no-store`. Proxy responses ignore upstream cache directives.
- **Key decision:** The BFF owns the authenticated response cache policy. Upstream `public`, `private`, or missing directives cannot enable storage.
- **Gotchas:** A real shared-cache deployment was not available for a two-session integration test. The host must configure intermediaries to honor `no-store`.
- **Test coverage:** Proxy route tests verify `public`, `private`, and absent upstream directives all produce `no-store`; the authenticated user route checks the same header.

### Patched Runtime Dependencies

- **Date completed:** 2026-12-23 21:52 GMT
- **What shipped:** Ktor and its Gradle plugin are upgraded to `3.6.3`. A catalog-managed Netty BOM pins runtime Netty modules to `4.2.22.Final`.
- **Key decision:** Use the latest stable Ktor release available and a Netty BOM newer than the minimum advisory fix, so every Netty runtime module resolves consistently.
- **Gotchas:** Ktor `3.6.3` deprecates `Accept-Charset`; the proxy no longer forwards that header. No general SCA tool was run; the three advisories in the plan were checked against resolved Ktor and Netty artifacts.
- **Test coverage:** `./gradlew test` passes on the upgraded runtime graph. Gradle dependency insight confirms Ktor server sessions `3.6.3`, Netty HTTP codecs and transport `4.2.22.Final`.
- **Advisories:** Ktor `3.6.3` includes fixes for CVE-2026-123317 (fixed in `3.6.1`) and CVE-2026-142046 (fixed in `3.6.2`); Netty `4.2.22.Final` is later than the `4.2.13.Final` fix for CVE-2026-42580.

### Bounded Session and Proxy Resources

- **Date completed:** 2026-12-23 22:06 GMT
- **What shipped:** In-memory session storage now limits the store to 2,000 entries and 32 KiB per serialized session. It expires idle entries after 30 minutes and all entries after 8 hours. Proxy response streaming is bounded to 25 MiB, 30 seconds, and 100 concurrent upstream requests by default.
- **Key decision:** The proxy uses `HttpStatement.execute {}` with an 8 KiB buffer, flushes each chunk, and releases its semaphore in `finally`. Known oversized bodies return `413`; an unknown-length response that crosses the cap is terminated after streaming begins.
- **Gotchas:** A client may observe a truncated response if an unknown-length upstream body crosses the cap after response headers have been sent. In-memory capacity overflow rejects new writes. Production session stores still need their own expiry and size enforcement.
- **Test coverage:** Deterministic store tests cover expiry, capacity reuse, entry count, and serialized size. Auth route tests cover repeated anonymous logins. Proxy tests cover known and unknown response sizes, timeout cancellation, concurrency, and a real Netty/CIO client disconnect that closes a chunked JDK HTTP upstream.
- **Complexity:** The full suite passes. `lizard` found no threshold violations or warnings; maximum complexity was CCN 11 in `OidcService.refreshTokens`. The route and metadata helpers were split, and no further complexity reduction was needed within the configured thresholds.

### CSRF-Protected POST Logout

- **Date completed:** 2026-12-23 22:12 GMT
- **What shipped:** GET logout is removed. `/bff/user` now returns only the `/bff/logout` path, and logout requires POST with the session CSRF token in the configured header.
- **Key decision:** The browser obtains the CSRF token from `/bff/user` and sends it in a header; URLs and logout logs contain no token.
- **Gotchas:** Clients that used GET logout or appended `sid` to a URL must change to POST.
- **Test coverage:** Auth route tests reject missing, mismatched, and stale CSRF headers; accept the current token; verify GET is unavailable; and assert the user response's logout path has no token.

### OIDC Discovery and Identity Binding

- **Date completed:** 2026-12-23 22:23 GMT
- **What shipped:** Discovery issuer must match configured `authority`. Provider endpoints must use an allowed HTTPS origin, and OIDC and JWKS requests do not follow redirects. JWKS bodies are limited to 1 MiB.
- **Key decision:** Cross-origin provider endpoints require an exact `allowedEndpointOrigins` entry. HTTP is allowed only for explicitly listed loopback endpoints in non-production mode.
- **Gotchas:** Hosts using a separate JWKS, UserInfo, or token origin must add that exact origin. The application closes the OIDC service wrapper when auth routes stop.
- **Test coverage:** Signed-token and route tests reject mismatched issuers, insecure and disallowed endpoints, discovery and JWKS redirects, missing or mismatched UserInfo subjects, and refreshed subject/audience changes. Valid refresh identity and callback failure paths also pass.

### Explicit OIDC Client Authentication

- **Date completed:** 2026-12-23 22:26 GMT
- **What shipped:** OIDC client authentication is configured as `CLIENT_SECRET_BASIC`, `CLIENT_SECRET_POST`, or `NONE`. The service no longer changes methods or retries as a public client after `invalid_client`.
- **Key decision:** A public client must explicitly select `NONE`; confidential methods require a nonblank secret and must be advertised by provider metadata when methods are listed.
- **Gotchas:** Deployments that previously relied on metadata-driven selection or retry fallback must set the intended method in `KbffConfiguration`.
- **Test coverage:** Service tests verify no downgrade on code exchange or refresh and verify an explicitly configured public client uses `NONE`.

### Claim and Diagnostic Data Exposure

- **Date completed:** 2026-12-23 22:31 GMT
- **What shipped:** `/bff/user` now applies `security.exposedClaims` and reserves claim names with the `bff:` prefix. Public OIDC errors use fixed messages. Authentication, proxy, and OIDC diagnostics omit state, query values, token values, and provider error bodies.
- **Key decision:** The default allowlist includes standard profile and role claims. Applications can add required names through `exposedClaims`; provider claims cannot override BFF-owned names.
- **Gotchas:** Applications that need custom claims must add them to the explicit allowlist. Error responses no longer include provider or network details.
- **Test coverage:** Sentinel tests confirm sensitive claims and provider error details are absent from browser responses and logs; proxy query sentinels are also absent from logs. Tests confirm allowed name and role claims remain and provider-supplied `bff:logout_url` is replaced.

### Active Upstream Content Isolation

- **Date completed:** 2026-12-23 22:35 GMT
- **What shipped:** Proxy responses with HTML, XHTML, or SVG content types now override upstream inline disposition and force download. They include a sandbox CSP and `X-Content-Type-Options: nosniff`.
- **Key decision:** Apply isolation at the BFF response boundary instead of trusting the upstream's CSP or disposition headers.
- **Gotchas:** The library response headers are tested, but browser behavior and host security-header integration still require a deployment check.
- **Test coverage:** Proxy tests return controlled HTML and SVG with upstream `inline` disposition and verify attachment, sandbox, and `nosniff` headers.

### One-Time Login Transactions

- **Date completed:** 2026-12-23 22:42 GMT
- **What shipped:** Login state, nonce, verifier, and return URL are stored in a separate server-side transaction. An opaque, HTTP-only binding cookie links the browser to the transaction. Callback handling atomically consumes it before token exchange.
- **Key decision:** A login attempt does not replace the authenticated session. Successful callback rotates the existing transport ID; failed setup or callback leaves the previous session intact.
- **Gotchas:** Production `KbffSessionStorage` implementations must provide atomic `consume` across instances. The default method fails closed. The binding cookie is `Secure` and uses the `__Host-` prefix in production.
- **Test coverage:** Auth route tests cover failed setup while authenticated, successful login ID rotation, rejected replay, and concurrent callbacks with exactly one token exchange. Storage tests confirm a transaction can be consumed only once.

### Proxy HTTP Framing and Error Handling

- **Date completed:** 2026-12-23 23:04 GMT
- **What shipped:** Proxy requests use engine-generated framing, response forwarding filters hop-by-hop and `Connection`-nominated headers, and safe status-specific headers are retained. Upstream client failures map to generic `502` or `504` responses; cancellation still propagates.
- **Key decision:** The proxy client does not inherit caller `expectSuccess`, redirect, or other client-level plugins. A response-size limit or client disconnect closes the upstream stream.
- **Gotchas:** Unknown-length responses that exceed the cap can end as truncated streams. The host must handle the documented proxy status and partial-stream behavior.
- **Test coverage:** Real-engine tests cover chunked uploads, redirects, client cancellation, and upstream disconnect. Route tests cover `401`, `405`, `429`, and `206` headers with caller `expectSuccess=true`, generic client failures, and cancellation behavior.

### Endpoint and Build Hardening

- **Date completed:** 2026-12-23 23:12 GMT
- **What shipped:** Production configuration rejects HTTP OIDC and proxy endpoints. Safe proxy methods are denied unless each endpoint explicitly enables them. CI actions use immutable SHAs, write permissions are limited to tag releases, and the Gradle wrapper has a verified distribution checksum.
- **Key decision:** A host must list only methods that are genuinely safe for each downstream endpoint. No safe method is enabled by default.
- **Gotchas:** KBFF cannot inspect whether a specific downstream `GET`, `HEAD`, or `OPTIONS` handler changes state. The host must verify each opt-in method. The deployed shared cache and browser/CSP behavior were not available for integration testing.
- **Test coverage:** Configuration tests reject insecure production endpoints. Proxy tests show `GET` is rejected without endpoint opt-in. Build-policy tests verify action pins, permissions, and the Gradle checksum. `./gradlew test` passes.
- **Follow-up:** Validate each host-approved `GET`, `HEAD`, and `OPTIONS` operation against the deployed downstream, and test shared-cache and browser/CSP behavior in the host application.