### Security Remediation Plan 8

Derived from: the security review completed in this session  
Last updated: `2026-12-29`  
Status: Open — repository remediations are verified; deployment gates remain

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root.

### Purpose & Inputs

- [ ] Address the findings from the latest security review.
- [x] Work in the order below: High, Medium, then lower-priority hardening.
- [x] Check off a task only after its implementation and verification are complete.
- [x] Keep the existing security controls and test them as changes are made.
- [ ] Record deployment assumptions, test results, and any accepted risks before release.

The review findings are based on static inspection. The review did not reproduce the reported exploits or run tests. Severity depends on the conditions in each workstream. No review can guarantee that all security issues have been found.

### Execution Order & Milestones

- [ ] Milestone 1 (High): Workstreams 1–5 complete and verified.
- [x] Milestone 2 (Medium): Workstreams 6–8 complete and verified.
- [ ] Milestone 3 (Hardening): Workstreams 9–12 complete and verified.
- [ ] Milestone 4 (Release Gate): all findings closed or their remaining risks approved.

Dependencies:

- [ ] Coordinate login registration, logout revocation, and callback commit changes across Workstreams 1 and 2.
- [x] Keep login-binding expiry separate from any revocation retention required by Workstreams 1 and 2.
- [x] Use valid session identity claims in refresh tests for Workstreams 6–8 and 10.
- [ ] Check the deployed HTTP engine, session store, ingress, and provider configuration before closing their related findings.

### Workstream 1: Pending Login Across Instances (High)

Login coordination uses process-local maps. Logout on one instance may not revoke a pending login on another instance, even when they share session storage. An in-flight callback may then create a session after logout.

#### Objective
- [x] Require a declared shared, linearizable coordinator in production; the default process-local coordinator is rejected at startup.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and auth route tests.
- [x] Added the public `KbffLoginCoordinator` contract for host-provided shared storage.

#### Implementation steps
- [x] Add coordinator injection and reject a process-local coordinator in production.
- [x] Require the coordinator contract to serialize registration, revocation, and callback commit.
- [x] Document the required shared storage and callback-routing guarantees.

#### Test updates
- [ ] With shared storage and two instances, pause a callback on instance A, log out through instance B, then resume the callback.
- [x] Confirm that the callback cannot create a usable session when logout reaches a second route installation using the same coordinator.
- [ ] Test callback routing, failover, and unavailable coordination storage.

#### Done criteria
- [ ] A real distributed coordinator and multi-process deployment must demonstrate this property before the host marks a deployment supported.

#### Conditions and impact
- [ ] Verify the real deployment topology and request ordering. The repository test uses two route installations in one process; it does not verify a distributed adapter, process restart, failover, or rebalancing.

### Workstream 2: Logout Before Login Registration (High)

Login reads its parent session before it registers the login. If logout occurs between those operations and finds no tracked parent entry, it may record no revocation that stops the delayed login.

#### Objective
- [x] Record parent-session revocation before a delayed registration can occur.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and auth route tests.
- [x] `domain/repository/KbffLoginCoordinator.kt` defines shared atomic registration/revocation requirements.

#### Implementation steps
- [x] Bind registration and revocation atomically in the process-local coordinator and require a shared linearizable implementation in production.
- [x] Record a parent revocation tombstone even when no login has registered yet.
- [x] Bound parent revocation state and fail closed at capacity.

#### Test updates
- [ ] Pause login after its parent-session read but before registration; complete logout, then resume login and callback.
- [x] Verify pre-registration revocation blocks a delayed registration in the coordinator test.
- [ ] Test persistent session storage after coordinator state is lost, and retain coverage for logout after registration.

#### Done criteria
- [ ] Exercise the pre-registration race through real routes with the host's shared persistent session and coordination stores.

#### Conditions and impact
- [ ] The coordinator regression test verifies the ordering primitive, not a full provider-backed route race or production store.

### Workstream 3: Anonymous Login Capacity Exhaustion (High)

Bindings use a shared browser-generation expiry instead of each transaction's expiry. One anonymous client may retain expired bindings, fill the instance-wide capacity, and extend their retention through logout.

#### Objective
- [x] Expire each binding independently and cap pending bindings per browser generation.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt` and auth route tests.

#### Implementation steps
- [x] Give each login binding an independent five-minute expiry and prune it separately from browser revocation state.
- [x] Limit pending bindings to 10 per browser generation, in addition to the instance limit.
- [x] Keep browser revocation retention separate from binding expiry.

#### Test updates
- [x] Use a fake clock to confirm expired bindings are removed while their browser entry remains active.
- [x] Revoke an anonymous browser, advance beyond the transaction lifetime, and confirm another browser can register.
- [x] Retain one-time callback behavior and test browser revocation separately from expired binding retention.

#### Done criteria
- [x] Stale bindings cannot hold instance-wide capacity for the browser revocation retention period.

#### Conditions and impact
- [ ] The per-browser and independent expiry controls are tested. Review the instance-wide rate limits and ingress behavior in the host deployment.

### Workstream 4: OIDC Transport Hostname Verification (High)

`OidcService` relies on the injected client engine for TLS hostname verification. A chain-only CIO configuration can accept a trusted certificate with a mismatched IP address, according to a source test.

#### Objective
- [ ] Require hostname verification for every injected OIDC HTTP engine.

#### Affected files
- [x] `domain/service/OidcService.kt` and OIDC HTTP client configuration.
- [x] OIDC transport regression test rejects HTTPS IP-literal endpoints before network requests.

#### Implementation steps
- [ ] Reject HTTPS OIDC endpoints with IP-literal hosts. This reduces the reported CIO IP-SAN case but does not detect an injected engine that disables DNS-name verification.
- [x] Document the injected-client and separate JWKS transport requirements.

#### Test updates
- [ ] Test matching and mismatched DNS-name certificates against discovery, token, PAR, and UserInfo with each supported deployed engine.
- [x] Confirm that an HTTPS IP-literal OIDC endpoint fails before it receives a request.
- [ ] Test the separately configured JWKS transport against the same hostname-verification requirement in deployment.

#### Done criteria
- [ ] Verify hostname checking for every supported injected engine; arbitrary engine configuration cannot be validated by this library yet.

#### Conditions and impact
- [ ] HTTPS IP-literal endpoints are rejected, but a custom or misconfigured injected engine may still disable DNS hostname checks. Verify the actual host engine and trust configuration before release.

### Workstream 5: Revoked Session Resurrection in the Development Store (High)

The development store removes revocation tombstones after five minutes or under capacity pressure, despite the session storage contract's permanent-write restriction. A delayed session write may recreate a revoked identifier.

#### Objective
- [x] Prevent the in-memory store from recreating a revoked session identifier.

#### Affected files
- [x] `data/repository/InMemoryKbffSessionStorage.kt` and session storage tests.
- [x] `domain/repository/KbffSessionStorage.kt` contract reviewed; no production implementation exists in this repository.

#### Implementation steps
- [x] Retain revocation tombstones for the process lifetime; fail closed before deleting a session or accepting new sessions when tombstone capacity is reached.
- [ ] Verify a durable production store with atomic, durable revocation and stale-write protection; the host supplies this implementation.
- [x] Document the development-only store and its fail-closed capacity behavior.

#### Test updates
- [x] Advance beyond the former retention period, then confirm the old identifier remains rejected.
- [x] Exercise tombstone capacity; the store refuses new sessions and additional revocations instead of evicting old tombstones.
- [ ] Verify the production storage implementation's revocation and stale-write guarantees.

#### Done criteria
- [x] A revoked identifier cannot be recreated by a stale write in the repository's in-memory implementation.

#### Conditions and impact
- [ ] Verify the host's durable store separately. The in-memory implementation remains process-local and is not suitable for production.

### Workstream 6: ID-Token Audience and Authorized Party (Medium)

The ID-token validation path requires the client in `aud`, but does not enforce a trusted additional-audience policy or require a matching `azp`.

#### Objective
- [x] Accept ID tokens only for the configured trusted audiences and authorized party.

#### Affected files
- [x] `domain/service/OidcService.kt` and signed-token validation tests.
- [x] `oidc.trustedIdTokenAudiences` configuration with duplicate, blank, and client-ID checks.

#### Implementation steps
- [x] Default to the client ID only and allow exact additional audiences through explicit configuration.
- [x] Validate `azp` and require this client for multi-audience tokens on login and refresh.
- [x] Preserve refresh identity and audience-set binding checks.

#### Test updates
- [x] Add signed-token login and refresh tests for untrusted audiences and mismatched `azp`.
- [x] Confirm valid single-audience and explicitly trusted multi-audience tokens follow the policy.
- [x] Assert rejected tokens cannot establish or refresh an authenticated session.

#### Done criteria
- [x] Login and refresh reject tokens that violate the configured audience or authorized-party policy.

#### Conditions and impact
- [ ] Verify provider-specific trusted additional audiences before configuring them. No callback-only token substitution was established.

### Workstream 7: ID-Token Not-Before Validation (Medium)

The ID-token validation path does not reject a validly signed token with a numeric `nbf` in the future.

#### Objective
- [x] Reject an ID token that is not yet valid according to its `nbf` claim.

#### Affected files
- [x] `domain/service/OidcService.kt` and signed-token validation tests.

#### Implementation steps
- [x] Enforce numeric `nbf` with a 60-second clock-skew allowance for login and refresh.
- [x] Fail closed for malformed `nbf` claims.

#### Test updates
- [x] Add signed-token login and refresh tests with future `nbf` values.
- [x] Test absent, past, within-skew, and malformed claim values.
- [x] Confirm rejected tokens cannot establish or refresh an authenticated session.

#### Done criteria
- [x] Tokens outside the defined `nbf` policy are rejected on login and refresh.

#### Conditions and impact
- [ ] Confirm provider behavior as part of deployment acceptance. The finding is a validation gap, not an observed bypass against a conforming provider.

### Workstream 8: Refresh Concurrency Limits (Medium)

Token refresh runs before the proxy acquires its global and per-principal permits. Refresh coordination is per session, so separate sessions can issue concurrent provider requests outside those limits.

#### Objective
- [x] Bound concurrent token refresh work across sessions and principals before requests reach the provider.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt` and proxy refresh tests.
- [x] Proxy concurrency settings and refresh integration tests.

#### Implementation steps
- [x] Acquire global and per-principal permits before session resolution can trigger refresh.
- [x] Preserve per-session coordination, cancellation, timeouts, and permit release.
- [x] Document that limits apply per route installation, not across instances.

#### Test updates
- [x] Block refresh for distinct sessions of one principal and confirm the per-principal limit.
- [x] Exercise a second principal and confirm the global limit and permit release after completion.
- [x] Retain coverage for per-session refresh coordination, cancellation, and timeouts.

#### Done criteria
- [x] Concurrent refresh requests remain within the documented limits in the tested scenarios.

#### Conditions and impact
- [ ] Limits are local to one route installation. Review aggregate provider concurrency across all deployed instances.

### Workstream 9: Compressed Proxy Response Size (Lower-Priority Hardening)

The proxy limits bytes read from upstream but can forward compressed responses that expand beyond that limit in the browser, depending on the HTTP engine and client.

#### Objective
- [x] Define and enforce a limit for the forwarded, unencoded proxy response representation.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt` and proxy response tests.
- [x] Proxy response-size documentation.

#### Implementation steps
- [x] Define the limit as bytes in an unencoded forwarded representation.
- [x] Request identity encoding and reject unexpected content encodings with `502`.
- [x] Retain the response byte cap and document that deployment/browser verification remains open.

#### Test updates
- [ ] Verify the policy with the deployed engine and a real browser or client.
- [x] Confirm with a proxy response test that gzip is not forwarded and identity encoding is requested.

#### Done criteria
- [ ] Verify compressed-response behavior with the host's actual HTTP engine and browser before release.

#### Conditions and impact
- [ ] A response with a non-identity `Content-Encoding` is rejected. Test the actual engine and browser; no browser resource-exhaustion reproduction was run.

### Workstream 10: Refresh Regression Test Coverage (Lower-Priority Hardening)

Some refresh regression tests use sessions without identity claims, so validation rejects them before the token request. They do not prove the intended refresh response behavior.

#### Objective
- [x] Ensure refresh regression tests reach the token endpoint and verify the intended failure.

#### Affected files
- [x] `src/test/kotlin/com/knowledgespike/feature/kbff/domain/service/OidcServiceIdTokenValidationTest.kt`.
- [x] `src/test/kotlin/com/knowledgespike/feature/kbff/domain/service/OidcServiceTest.kt`.

#### Implementation steps
- [x] Give refresh test sessions valid identity claims so the tests reach the token request.
- [x] Assert the endpoint was called and the expected reauthentication error is returned for a missing replacement ID token.

#### Test updates
- [x] Run the corrected tests and confirm the specific reauthentication error.
- [x] Retain separate coverage for rejection of sessions with missing identity claims.

#### Done criteria
- [x] Refresh regression tests exercise the token response and check the specific intended failure.

### Workstream 11: Refresh Documentation (Lower-Priority Hardening)

The user guide says that a missing replacement ID token is retained, while the README says refresh fails.

#### Objective
- [x] Make the user guide match the supported refresh behavior.

#### Affected files
- [x] `docs/KBFF-USER-DOCS.md` and `README.md`.

#### Implementation steps
- [x] State that a missing replacement ID token requires reauthentication.
- [x] Align the guide and README with the tested refresh contract.

#### Test updates
- [x] Confirm refresh tests verify the behavior described in both documents.

#### Done criteria
- [x] The user guide, README, and refresh tests describe and enforce the same behavior.

### Workstream 12: Dependency and Build Integrity (Lower-Priority Hardening)

The review found no Gradle dependency lockfiles or `gradle/verification-metadata.xml`. A compromised dependency artifact or repository could affect a release build.

#### Objective
- [x] Lock and verify the resolved Gradle dependency graph in CI.

#### Affected files
- [x] Gradle dependency locking, lockfiles, and `gradle/verification-metadata.xml`.
- [x] Build workflow runs strict dependency verification.

#### Implementation steps
- [x] Enable dependency locking and SHA-256 verification for resolved build configurations.
- [x] Verify missing module hashes against Maven Central sidecars and test that a mismatched checksum fails compilation.
- [x] Scan 214 unique locked Maven coordinates with OSV; no advisories were returned on `2026-12-29`.

#### Test updates
- [x] Verify expected dependencies resolve and a mismatched artifact checksum is rejected.
- [x] Run `./gradlew --dependency-verification=strict --write-locks check` successfully.

#### Done criteria
- [x] Release dependencies are locked and verified, and the resolved project dependency graph has been reviewed.

### Controls Observed and Review Limits

- [x] Preserve state, nonce, and PKCE checks; one-time login transactions; server-side sessions; and CSRF checks.
- [x] Preserve proxy path and header restrictions, disabled upstream redirects, and bounded request handling.
- [x] Preserve production HTTPS and secure host-prefixed session-cookie requirements.
- [ ] Verify runtime behavior, production ingress, shared storage, browser behavior, and the conditional race scenarios in deployment tests.
- [x] Scan the 214 unique Maven coordinates in this project's locked dependency graph with OSV; no advisories were returned.

### Release Gate Checklist

- [ ] Workstreams 1–12 are complete, or remaining risks and exceptions are documented and approved.
- [x] Targeted session, authentication, OIDC, proxy, and dependency checks pass; record the commands and results below.
- [ ] Deployment tests cover multiple instances, the supported shared session store, provider configuration, ingress limits, and the deployed HTTP engine.
- [x] Existing controls remain effective: state, nonce, and PKCE checks; one-time login transactions; session-bound CSRF checks; session rotation; and proxy path, header, and redirect restrictions.
- [ ] Confirm production HTTPS, secure host-prefixed cookies, browser behavior, and any relevant shared-cache behavior.
- [ ] Record unverified scenarios and deployment-specific assumptions before release.

### Traceability Matrix

- [x] Review finding 1 -> Workstream 1 -> production guard and shared-coordinator route regression evidence; multi-process proof remains open.
- [x] Review finding 2 -> Workstream 2 -> parent tombstone-before-registration test evidence; host-store route proof remains open.
- [x] Review finding 3 -> Workstream 3 -> binding expiry and capacity isolation tests.
- [ ] Review finding 4 -> Workstream 4 -> OIDC transport hostname-verification evidence.
- [x] Review finding 5 -> Workstream 5 -> revoked session stale-write protection tests for the development store.
- [x] Review finding 6 -> Workstream 6 -> audience and authorized-party validation tests.
- [x] Review finding 7 -> Workstream 7 -> ID-token `nbf` validation tests.
- [x] Review finding 8 -> Workstream 8 -> refresh concurrency limit tests.
- [x] Compressed response risk -> Workstream 9 -> identity-encoding policy test; deployed-engine and browser checks remain open.
- [x] Refresh test coverage gap -> Workstream 10 -> token endpoint and reauthentication assertions.
- [x] Refresh documentation mismatch -> Workstream 11 -> consistent documentation and test evidence.
- [x] Build integrity risk -> Workstream 12 -> locked, verified, and reviewed dependency evidence.

### Execution Notes

- `./gradlew --dependency-verification=strict --write-locks check` passed on `2026-12-29`.
- `git diff --check` passed. `lizard -l kotlin -w src/main/kotlin/com/knowledgespike/feature/kbff` reported no threshold violations.
- A temporary SHA-256 metadata mismatch was rejected while compiling tests. The trusted checksum was restored before the successful build.
- OSV queried 214 unique coordinates from `gradle.lockfile` and returned no advisories on `2026-12-29`.
- The repository does not include the host's distributed login coordinator or production session store. The route regression uses two installations in one process; it does not prove cross-process, restart, or failover behavior.
- The library rejects HTTPS OIDC endpoints with IP-literal hosts. It cannot detect an injected HTTP engine that disables DNS-name verification. Verify each supported deployed engine and the separate JWKS transport.
- The proxy response policy was tested with a mock engine. Verify compressed responses with the host's real HTTP engine and a browser. Concurrency limits are per route installation, so test aggregate provider load across all instances.
- The in-memory store keeps revocation tombstones for process lifetime and fails closed at capacity. It remains development/test-only; a production store needs durable atomic revocation and stale-write protection.