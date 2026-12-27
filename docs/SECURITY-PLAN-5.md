### Security Remediation Plan 5

Derived from: the security review completed in this session  
Last updated: `2026-12-27`

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [ ] Use this plan to address the findings from the latest security review.
- [ ] Work in the order below: High, Medium, then lower-priority hardening. Reassess the order when dependencies or new evidence require it.
- [ ] Add a failing regression test before each fix where practical. Check off a task only when its work and verification are complete.
- [ ] Keep the existing security controls and test them as changes are made.
- [ ] Record deployment assumptions, open decisions, and verification evidence. Do not treat a conditional finding as an established exploit.
- [ ] Create a commit for each completed workstream, subject to the agreed Git workflow.

The review was static. It did not run tests or establish an unconditional remote authentication bypass. Several findings depend on the host application, identity provider, upstream API, session store, or browser.

### Execution Order & Milestones

- [ ] Milestone 1 (High): Workstreams 1–5 are complete and verified.
- [ ] Milestone 2 (Medium): Workstreams 6–14 are complete and verified.
- [ ] Milestone 3 (Hardening): Workstream 15 is complete and verified.
- [ ] Milestone 4 (Release Gate): all findings have evidence, and remaining deployment risks are recorded.

Dependencies:

- [ ] Define shared session and login coordination semantics before relying on them across instances.
- [ ] Coordinate proxy redirect, response-content, header, and CSRF changes so their combined behavior is tested.
- [ ] Agree on claim freshness and identity binding before changing refresh behavior.
- [ ] Verify the production session store, identity provider, browser, upstream services, and resolved dependency graph before release.

### Workstream 1: Login and Logout Races (High)

#### Objective
- [ ] Prevent pending or delayed login callbacks from restoring a session after logout in the documented single-installation deployment.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, session and login transaction storage, auth route tests, and `README.md`.

#### Implementation steps
- [x] Associate login transactions with a browser generation and, when present, the existing transport session; validate revocation when a callback commits.
- [x] Make logout invalidate earlier pending transactions and sessions created by callbacks whose responses are still in flight, including the tested first-cookie race.
- [x] Replace the 30-second callback-to-session association with a browser-generation association retained through the maximum session lifetime.
- [x] Document the supported single-installation/session-affinity behavior and the lack of cross-instance or restart-safe coordination.

#### Test updates
- [x] Pause callback A during token exchange, start login B, log out, then release A; confirm no new session can authenticate.
- [x] Advance beyond the previous 30-second retention period and verify the committed session remains included in browser-generation revocation; verify concurrent commit/revocation ordering.
- [x] Pause a callback, log out with the existing session but without the new browser cookie, and verify that the callback is rejected. Test parent-capacity overflow and expiry.
- [x] Hold a committed callback response for 31 seconds while logout is in flight, then deliver its cookie and verify rejection. This uses Ktor's in-memory test transport; the test fails when the old 30-second retention is restored.
- [ ] Test a real delayed HTTP response, revocation failures, and cross-instance behavior; cross-instance and restart-safe deployments are not supported by this in-memory coordinator.

#### Done criteria
- [ ] No pending or delayed callback can create a usable session after logout, including when the first browser-generation cookie is still in flight.

Open deployment issue: production deployments that route one browser across multiple application instances, or require revocation state to survive a process restart, need a durable shared coordinator before this workstream is considered release-ready.

The first-cookie ordering is covered for logins carrying the existing transport session. Real delayed HTTP response delivery, revocation failures, and durable cross-instance coordination remain unverified.

### Workstream 2: Authorization Claim Freshness (High, Conditional)

#### Objective
- [x] Prevent stale ID-token claims from silently authorizing local routes after a refresh.

#### Affected files
- [x] `domain/service/OidcService.kt`, proxy refresh integration, `README.md`, and OIDC tests.

#### Implementation steps
- [x] Choose reauthentication when an existing session's refresh response omits a replacement ID token, because the service cannot establish freshness for arbitrary identity claims.
- [x] Reject that refresh response; the proxy denies the request rather than forwarding an expired access token.
- [x] Document the replacement-ID-token requirement and reauthentication behavior.

#### Test updates
- [x] Use a session with an old `roles=admin` claim and verify refresh without an ID token fails.
- [x] Verify the proxy denies the request when refresh fails because the provider omitted the replacement ID token.
- [x] Verify a signed replacement ID token plus current UserInfo replaces old roles, and unavailable UserInfo rejects refresh.

#### Done criteria
- [x] Local proxy authorization cannot silently rely on stale role claims under the documented refresh policy.

Provider compatibility note: existing sessions require an ID token in refresh responses. Providers that do not return one require another supported, authoritative claim-freshness integration before this policy can be relaxed.

### Workstream 3: Proxy Redirect Boundaries (High, Conditional)

#### Objective
- [x] Prevent upstream redirects from sending browser requests outside the configured proxy route boundary.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, proxy route tests, proxy integration tests, and `README.md`.

#### Implementation steps
- [x] Resolve redirect locations; reject traversal, encoded paths, and destinations outside the mapped upstream base and BFF proxy prefix.
- [x] Return `502` for redirects after unsafe methods, including `307` and `308`.
- [x] Keep automatic upstream redirect following disabled.

#### Test updates
- [x] Test root-relative cross-prefix redirects, dot segments, encoded traversal, allowed redirects, and redirects to other origins.
- [x] Use a real redirect-following HTTP client to test `307` and `308`, with a control proving method, body, and CSRF header preservation.

#### Done criteria
- [x] An upstream redirect cannot move a proxied browser request to an unauthorized BFF route under the supported policy.

### Workstream 4: Proxy Content Isolation (High, Conditional)

#### Objective
- [ ] Prevent untrusted upstream content from executing with BFF-origin privileges.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, host security-header guidance, and proxy tests.

#### Implementation steps
- [x] Recommend a separate untrusted-content origin; otherwise allow only selected safe response types and force others to a binary download.
- [x] Treat multipart responses as downloads, without interpreting their parts.
- [x] Add a sandbox policy and reject upstream bodies when pre-existing content headers conflict with isolation.

#### Test updates
- [x] Test HTML, XHTML, SVG, XML, XSL, `multipart/x-mixed-replace`, unknown, missing, ambiguous, and permitted safe types.
- [x] Run a real local Chrome 159 test against the proxy for HTML, SVG, XML, XSL, and multipart responses, with a script-execution control and header assertions.
- [ ] Verify actual deployed headers and browser behavior, including multipart content, in supported browsers.

Browser verification remains open for other browsers and the deployed host. The local headless Chrome test skips when the macOS Chrome executable is unavailable.

#### Done criteria
- [ ] The chosen isolation policy blocks execution of tested untrusted content; browser and deployment limits are documented.

### Workstream 5: CSRF on Host-Defined Routes (High, Conditional)

#### Objective
- [ ] Make CSRF protection explicit and effective for every cookie-authenticated mutation.

#### Affected files
- [x] `presentation/auth/KbffSecurity.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`, `README.md`, and security tests.

#### Implementation steps
- [ ] Enforce CSRF for every supported cookie-authenticated unsafe method. `kbffAuthRoutes` now installs the guard automatically, but provider-only and other session integrations still need explicit host configuration.
- [x] Clarify the host contract, exemptions, and safe-method assumptions; correct the claim of automatic global enforcement.

#### Test updates
- [x] Add a host-defined authenticated mutation and test missing, incorrect, and correct session-bound CSRF tokens.
- [x] Verify built-in proxy and logout tests; test the global guard with direct session use and multiple provider orders.
- [x] Test automatic guard installation, repeated installation, and rejection of conflicting settings.
- [ ] Verify that each host and downstream operation using an exempt method is read-only.

#### Done criteria
- [ ] Every supported cookie-authenticated mutation is protected under the documented integration.

Open integration issue: the guard covers only `KbffSession` and is automatic only when `kbffAuthRoutes` is installed. Provider-only hosts must install it, protect other session types, and verify all unsafe routes and safe-method behavior.

### Workstream 6: Shared Refresh Coordination (Medium)

Open design issue: `kbffProxyRoutes` does not receive a session-storage adapter or use the new opt-in `KbffRefreshSessionStorage` primitives. Ktor persists call-local session snapshots without an expected version. A production adapter must enforce linearizable refresh claims, conditional writes and revocation across every Ktor and host session mutation. An uncertain refresh outcome must not retry the same rotating token. Affinity alone is not sufficient across rebalancing or restart. The in-memory store's finite tombstones do not block arbitrarily delayed writes after expiry.

Partial groundwork: the opt-in contract and development-only in-memory implementation provide claims, snapshots, conditional updates and invalidation. Tests cover two coordinators sharing one in-memory store, cancellation, stale writes, logout, rotation and expiry. This is not a two-instance production integration.

Local logout regression resolved: logout now obtains the transport ID through the registered Ktor provider, requires that its server-side storage is the same instance configured for `kbffAuthRoutes`, and uses the provider serializer to validate a claimed-session snapshot. It validates CSRF before conditionally revoking the matching claim; missing or incorrect CSRF, a mismatched store, a stale claim, or a store error does not report successful logout. The two original route regressions and added fail-closed cases pass with the in-memory implementation. This does not complete Workstream 6: the proxy does not use the claim API, and shared-store, multi-instance, restart, and general response-time-write coordination remain unimplemented and unverified.

#### Objective
- [ ] Prevent concurrent instances from reusing rotating refresh tokens or overwriting newer session state.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, session storage interfaces and implementations, and proxy integration tests.

#### Implementation steps
- [ ] Define shared atomic coordination for refresh, re-read the session under that coordination, and use conditional writes or equivalent version checks.
- [ ] Define failure and recovery behavior when a provider rotates a token but later refresh processing fails.
- [ ] Document single-instance limitations for stores that do not provide the required guarantees.

#### Test updates
- [ ] Exercise two instances with shared storage and single-use refresh tokens; verify that only one refresh uses a given token.
- [ ] Test concurrent logout, stale writes, refresh failure, rotation, and recovery without overwriting newer state.

#### Done criteria
- [ ] Supported shared-store deployments coordinate refresh and preserve revocation and newer session state.

### Workstream 7: Login and Revocation Capacity (Medium)

Open design issue: the current in-memory store deliberately fails closed on revocation overflow to prevent delayed writes from recreating revoked IDs. Removing that blackout without a replacement bounded revocation design would weaken security. The built-in login admission limit uses the observed remote address; behind a proxy, users may share an address and need a trusted ingress rate-limit policy. The built-in store remains development/test only.

#### Objective
- [ ] Limit denial of service from anonymous login transactions and revocation churn.

#### Affected files
- [ ] `presentation/route/KbffAuthRoutes.kt`, `data/repository/InMemoryKbffSessionStorage.kt`, configuration, and auth and storage tests.

#### Implementation steps
- [x] Apply an address-based, process-local admission limit before anonymous login transactions consume shared capacity. Deployments still need trusted ingress limits.
- [ ] Avoid a global session-creation blackout under revocation overflow while retaining fail-closed protection against delayed writes.
- [x] Document capacity limits, monitoring, recovery, and the development/test scope of the supplied in-memory store.

#### Test updates
- [x] Test abusive and legitimate client addresses at admission capacity, expiry and recovery, plus the login route's `429` response.
- [ ] Test revocation churn, delayed writes, bounded storage, and the selected overflow behavior.

#### Done criteria
- [ ] Tested capacity pressure does not silently remove revocation guarantees or indefinitely block unrelated legitimate logins.

### Workstream 8: Credential Redaction (Medium)

#### Objective
- [x] Prevent diagnostic string representations from exposing credentials or sensitive claims.

#### Affected files
- [x] `domain/model/KbffSession.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`, and their tests.

#### Implementation steps
- [x] Redact session and principal string representations, including tokens, CSRF values, transaction secrets, identifiers, and claims.
- [x] Review related diagnostic paths without assuming that secret logging has already occurred.

#### Test updates
- [x] Use sentinel secrets and claims to verify that neither representation includes sensitive values.
- [x] Confirm useful non-sensitive diagnostics remain available where needed.

#### Done criteria
- [x] Tested session and principal diagnostics do not disclose the sentinel credentials or claims.

Standalone `KbffClaim` values are not redacted and should not be logged.

### Workstream 9: OIDC Configuration Consistency (Medium, Conditional)

#### Objective
- [x] Prevent cached metadata from one provider being used with another provider's credentials or configuration.

#### Affected files
- [x] `domain/service/OidcService.kt`, `domain/model/KbffConfiguration.kt`, and OIDC configuration and service tests.

#### Implementation steps
- [x] Take and validate an isolated provider configuration snapshot for the service lifetime.
- [x] Document that reconfiguration requires a new service and host-managed replacement.

#### Test updates
- [x] Warm provider A's metadata cache, change to provider B, and verify that B's credentials never reach A.
- [x] Test concurrent requests from the original service after the host configuration changes. Live replacement of services is managed by the host and is not provided by the library.

#### Done criteria
- [x] Metadata, endpoints, credentials, and issuer validation use the service's configuration snapshot.

### Workstream 10: OIDC Transport Trust (Medium, Conditional)

Open integration issue: the injected Ktor engine's certificate and hostname policy is not inspectable or enforced by the service API. `sslCertificatePath` applies to JWKS only. A custom chain-only CIO trust manager accepted a hostname mismatch in a real test; the default CIO policy was not established. Hosts must configure and test their actual engine.

#### Objective
- [ ] Apply a trusted and consistent TLS policy to all OIDC endpoints.

#### Affected files
- [ ] `domain/service/OidcService.kt`, `domain/util/SslTrustUtils.kt`, client configuration, and TLS integration tests.

#### Implementation steps
- [ ] Enforce one trusted TLS policy for discovery, token, PAR, UserInfo, and JWKS requests, or enforce a trusted injected-engine contract. JWKS now enforces certificate and hostname checks, but the injected engine remains host-controlled.
- [x] Document how private CAs, certificate validation, and hostname verification are configured for each transport.

#### Test updates
- [x] Perform real TLS handshakes for trusted private CA, untrusted CA, and hostname mismatch cases on JWKS and injected CIO discovery paths.
- [x] Verify that the JWKS certificate configuration does not configure or guarantee the injected engine's hostname policy.
- [ ] Verify the actual host engine and all deployed endpoint transports.

#### Done criteria
- [ ] All supported OIDC requests reject untrusted certificates and hostname mismatches under the documented policy.

### Workstream 11: JWKS Availability and Cancellation (Medium)

Remaining limitation: cancellation stops the coroutine from waiting, but the blocking connection may take longer to close. Cached keys can remain usable for up to five minutes after removal; concurrent or rate-limited rotation attempts can temporarily fail. Verify these limits with the deployed provider.

#### Objective
- [ ] Prevent slow JWKS retrieval from unnecessarily blocking request threads or exhausting bounded workers.

#### Affected files
- [ ] `domain/service/OidcService.kt` and OIDC validation tests.

#### Implementation steps
- [x] Run validation on a bounded worker pool with cancellable waiting.
- [x] Reuse a bounded JWKS cache with rate-limited refresh for new key IDs; retain issuer, key, and signature validation.
- [x] Preserve deadlines and bounded resource use when the provider is unavailable.

#### Test updates
- [x] Test concurrent slow JWKS responses, worker or queue saturation, timeouts, and cancellation.
- [x] Test new-key-ID rotation and ensure valid keys refresh without accepting invalid signatures.
- [x] Test same-key-ID rotation, invalid signatures, and bounded concurrent refresh attempts.
- [ ] Verify prompt connection closure and rotation behavior with the deployed provider.

#### Done criteria
- [ ] Slow JWKS responses remain bounded and cancellable while token validation remains fail-closed.

### Workstream 12: Configured Proxy Query Parameters (Medium)

#### Objective
- [x] Reject caller-supplied query keys that match configured target query keys.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, proxy configuration guidance, and proxy integration tests.

#### Implementation steps
- [x] Reject collisions with configured target query keys after URL decoding.
- [x] Document that downstream services must enforce tenant and resource authorization and account for their own query normalization.

#### Test updates
- [x] Test a configured key and a caller-supplied duplicate against an upstream that selects the last value.
- [x] Confirm non-colliding and repeated caller parameters retain their intended semantics.

#### Done criteria
- [x] Caller input cannot repeat a configured query key under the supported case-sensitive decoded-key policy. Upstream normalization remains a deployment responsibility.

### Workstream 13: Refresh Token and Session Binding (Medium, Conditional)

#### Objective
- [x] Reject a refresh token that does not match the supplied session.

#### Affected files
- [x] `domain/service/OidcService.kt`, refresh callers, OIDC service tests, and `README.md`.

#### Implementation steps
- [x] Reject mismatched or blank refresh-token inputs before any provider request.
- [x] Require issuer, subject, and client audience claims for session refresh, and document the separate sessionless token operation. Session storage must preserve claims from validated login.

#### Test updates
- [x] Supply a token from another session and omit the replacement ID token; confirm rejection without contacting the provider.
- [x] Test valid refresh, missing identity, missing token, and rotated token paths.

#### Done criteria
- [x] A session refresh cannot use a different supplied refresh token; the session's identity claims must come from trusted validated login state.

### Workstream 14: Refresh Authentication Time (Medium, Conditional)

#### Objective
- [x] Preserve the original authentication time when refresh responses contain a replacement ID token.

#### Affected files
- [x] `domain/service/OidcService.kt`, signed ID-token validation tests, and `README.md`.

#### Implementation steps
- [x] Reject changed or unproven replacement `auth_time` values; retain the original value when a replacement omits it.
- [x] Document that hosts must reject missing `auth_time` for recent-authentication decisions and apply their own freshness policy.

#### Test updates
- [x] Test signed refresh responses with unchanged, changed, and omitted `auth_time`, including an original token without the claim.

#### Done criteria
- [x] Refresh cannot silently make an old authentication appear newer under the documented policy.

### Workstream 15: Lower-Priority Hardening and Deployment Checks

Open deployment checks: production header ownership, shared-store delayed writes, deployed cookie attributes, concurrent upload memory, dependency advisories, provider logout revocation, and sensitive query propagation require host-specific evidence. They were not verified in this repository session.

Repository dependency evidence: the Ktor BOM aligns `ktor-server-di-jvm` with Ktor `3.6.3` instead of Koin's requested `3.4.0`. An OSV batch query on `2026-12-27` returned no advisory matches for 128 Maven coordinates extracted from this library's resolved runtime report. This is not a scan of the consuming application's graph or a guarantee that dependencies are vulnerability-free.

#### Objective
- [ ] Close test gaps and verify deployment-specific security assumptions.

#### Affected files
- [ ] `presentation/auth/KbffSecurity.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`, session storage integration, proxy configuration, `README.md`, and relevant tests.

#### Implementation steps
- [ ] Enforce the required minimum policy without weakening stricter protections. Configured CSP is now added alongside existing CSP, with recognized framing restrictions preserved; other headers remain host-owned defaults and may be changed by later components.
- [ ] Document and verify production session-store guarantees for revocation, rotation, and delayed writes across instances.
- [ ] Verify that the deployed `__Host-BFF_SESSION` cookie has `Secure`, `Path=/`, and no `Domain`, and that old cookies are rejected.
- [ ] Set aggregate proxy upload and concurrency limits from the deployment memory budget; consider bounded streaming or spooling.
- [ ] Inspect and scan the consuming application's resolved dependency graph; record advisory dispositions and deployment configuration.
- [ ] Review logout token revocation and sensitive query propagation where the host uses those features; record applicable risks and decisions.
- [x] Require a nonblank validated subject for UserInfo requests and reject a different returned subject.

#### Test updates
- [x] Test weak, missing, and stricter pre-existing CSP and framing headers, including error responses and proxy sandbox preservation.
- [ ] Verify non-CSP header minimums after all host plugins and reverse proxies.
- [ ] Test delayed writes against the actual production store and load-test concurrent near-limit uploads with the deployment heap.
- [x] Give the value-based-session rejection fixture valid expiry timestamps and token expiry; confirm it fails if the server-side-session guard is removed.
- [x] Test UserInfo with missing, blank, matching, and mismatched subjects.
- [ ] Test deployed cookie attributes and old-cookie rejection.

#### Done criteria
- [ ] Header, storage, cookie, resource, and dependency assumptions have evidence or an explicitly approved exception.

### Release Gate Checklist

- [ ] Workstreams 1–15 are complete, with implementation and verification evidence for each finding.
- [ ] Targeted session, authentication, OIDC, proxy, configuration, and dependency checks pass.
- [ ] Deployment tests cover a real HTTP engine, supported session store, provider configuration, upstream services, and supported browsers.
- [ ] Existing controls remain effective: one-time transactions, state, nonce, PKCE, ID-token validation, session rotation, built-in CSRF checks, proxy destination and header restrictions, response limits, and `no-store` responses.
- [ ] The host verifies security headers, cookie attributes, safe methods, authorization checks, and any shared-cache behavior.
- [ ] Exceptions, remaining risks, and deployment-specific assumptions are documented and approved.

### Traceability Matrix

- [ ] Review findings 1–2 → Workstream 1 → pending and delayed callbacks cannot survive logout.
- [x] Review finding 3 → Workstream 2 → reauthentication when a refresh omits the replacement ID token, subject to provider claim freshness.
- [x] Review finding 4 → Workstream 3 → redirect confinement and unsafe-method behavior.
- [ ] Review finding 5 → Workstream 4 → untrusted content isolation and browser verification.
- [ ] Review finding 6 → Workstream 5 → CSRF protection for host-defined mutations.
- [ ] Review finding 7 → Workstream 6 → shared refresh coordination and conditional writes.
- [ ] Review finding 8 → Workstream 7 → login and revocation capacity under load.
- [x] Review finding 9 → Workstream 8 → redacted credential-bearing objects.
- [x] Review finding 10 → Workstream 9 → provider configuration and metadata consistency.
- [ ] Review finding 11 → Workstream 10 → consistent OIDC TLS trust.
- [ ] Review finding 12 → Workstream 11 → bounded, cancellable JWKS retrieval.
- [x] Review finding 13 → Workstream 12 → configured query collision rejection, subject to upstream normalization.
- [x] Review finding 14 → Workstream 13 → refresh token and session identity binding.
- [x] Review finding 15 → Workstream 14 → original authentication-time validation.
- [ ] Lower-priority and deployment checks → Workstream 15 → headers, store, cookies, resource budgets, test fixture, and dependencies.