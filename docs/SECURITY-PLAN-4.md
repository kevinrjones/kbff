### Security Remediation Plan 4

Derived from: the security review completed in this session
Last updated: `2026-12-28`

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [x] Use this plan to address the findings from the latest security review.
- [x] Work in the order below: High, Medium, then lower-priority integration gaps. Reorder work when dependencies require it.
- [ ] Write a failing test for each reproducible defect before implementing its fix. Check off a task only when its work and verification are complete.
- [ ] Preserve the existing security controls while making changes.
- [x] Record test results, deployment assumptions, and open risks before release.

The review was static. It did not run tests or inspect a deployed host. Some findings depend on host settings, a trusted provider, an upstream service, or browser behavior. The conditions below are not claims that a deployed system is vulnerable.

### Execution Order & Milestones

- [ ] Milestone 1 (High): Workstreams 1–5 are complete and verified.
- [ ] Milestone 2 (Medium): Workstreams 6–13 are complete and verified.
- [ ] Milestone 3 (Integration): Workstreams 14–15 are complete and verified.
- [ ] Milestone 4 (Release Gate): all findings have evidence or an approved risk disposition.

Dependencies:

- [ ] Coordinate session revocation, refresh coordination, and login transaction changes. Verify their behavior together with the supported session stores.
- [ ] Coordinate OIDC streaming, deadlines, cancellation, and TLS changes. Test discovery, token, PAR, UserInfo, and JWKS requests as applicable.
- [ ] Verify proxy content, redirect, method, and resource policies with the host and upstream configuration.
- [x] Inspect the resolved Logback runtime version and current advisories before choosing a supported version.

### Workstream 1: Session Revocation Races (High)

#### Review evidence
`data/repository/InMemoryKbffSessionStorage.kt:43-45,77-99`; `presentation/route/KbffAuthRoutes.kt:249-277`. A request can load a session before logout or rotation and write it after invalidation. The supplied store can recreate the old ID, so a holder of the old cookie can use it again. Other stores may have the same issue.

#### Objective
- [x] Prevent the built-in in-memory store from restoring a revoked session ID after logout or identifier rotation.

#### Affected files
- [ ] `data/repository/InMemoryKbffSessionStorage.kt`, session storage interfaces and implementations, `presentation/auth/KbffOidcAuthenticationProvider.kt`, `presentation/route/KbffAuthRoutes.kt`, and session integration tests.

#### Implementation steps
- [x] Use bounded revocation tombstones to reject writes from revoked session identifiers.
- [ ] Apply the same guarantee to logout and identifier rotation, including supported shared stores and multiple instances.
- [x] Prevent a delayed write from making a revoked in-memory session identifier usable again.

#### Test updates
- [x] Pause a request after it loads a session but before persistence. Complete logout, release the request, and confirm the old cookie stays invalid. (Verified against `InMemoryKbffSessionStorage` in `KbffAuthRoutesTest.kt`: `delayed session write paused before persistence cannot recreate a logged-out session`; external/production store verification remains tracked in `docs/SECURITY-PLAN-HITL.md`, Task 5A.)
- [ ] Repeat the race with login identifier rotation and check the new session remains usable.
- [ ] Test relevant response orderings and store implementations with deterministic barriers.

#### Done criteria
- [x] A late write cannot restore a revoked in-memory session identifier.

Open: external and multi-instance stores must implement the documented invalidation contract. A route-level response-order race test against a production store is not available here.

### Workstream 2: Active XML Content (High)

#### Review evidence
`presentation/route/KbffProxyRoutes.kt:438-442,468-472,534`. The active-content policy covers HTML, XHTML, and SVG, but not `application/xml` or `text/xml`. If an upstream serves attacker-controlled XML, a browser may render active content under the BFF origin. Impact depends on upstream content and host CSP.

#### Objective
- [x] Use response headers to isolate untrusted XML served through the proxy from BFF-origin privileges.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, host security-header guidance, and proxy tests.

#### Implementation steps
- [x] Use a safe response-type policy that downloads and sandboxes potentially active content, including `application/xml` and `text/xml`.
- [x] Retain `Content-Security-Policy` and `X-Content-Type-Options` protections and document host requirements.

#### Test updates
- [ ] Use real browsers to navigate to controlled XML responses containing active SVG or XHTML. Check that scripts do not run in the BFF origin.
- [ ] Test the deployed host policy and upstream content controls, including applicable security headers.

#### Done criteria
- [ ] The chosen policy prevents execution of tested untrusted XML in the BFF origin; remaining host-dependent risks are documented.

Open: a local headless Chrome 159 test (`chrome does not execute proxied active content` in `KbffProxySecurityIntegrationTest.kt`) already covers HTML, SVG, XML, XSL, and multipart responses; verification in other supported browsers and against deployed host headers remains open (see `docs/SECURITY-PLAN-HITL.md`, Task 10).

### Workstream 3: Session Cookie Isolation (High)

#### Review evidence
`README.md:90-97`; `presentation/auth/KbffOidcAuthenticationProvider.kt:302-309`. A compromised HTTPS sibling domain can set a parent-domain `BFF_SESSION` cookie containing an attacker-owned valid session ID. The victim may then use the attacker's account and disclose data entered there. Cookie ordering affects the result when a host cookie already exists; this does not itself give access to the victim's account.

#### Objective
- [x] Document the production `__Host-BFF_SESSION` cookie setup to prevent a sibling domain from injecting a parent-domain session cookie.

#### Affected files
- [ ] `README.md`, host session setup, `presentation/auth/KbffOidcAuthenticationProvider.kt`, and session integration tests.

#### Implementation steps
- [x] Document a production `__Host-BFF_SESSION` cookie with `Secure`, `Path=/`, and no `Domain` attribute.
- [x] Define how hosts expire the old `BFF_SESSION` cookie using its original attributes.
- [ ] Review duplicate session-cookie handling as defense in depth.

#### Test updates
- [ ] Test a sibling-domain injection of an attacker-owned valid session in a real browser, with and without an existing host cookie and with duplicate-cookie orderings.
- [ ] Verify cookie attributes and the migration behavior in the supported production setup.

#### Done criteria
- [ ] The documented production setup resists the tested sibling-domain cookie injection and has a verified migration path.

Open: Plan 6 (H-8) added fail-fast startup enforcement in `KbffAuthRoutes.kt` and `KbffOidcAuthenticationProvider.kt` requiring `__Host-`, `Secure`, `HttpOnly`, `Path=/`, `domain == null`, and `SameSite=Lax|Strict` when `isProduction = true`. Real-browser sibling-domain injection and old-cookie migration checks remain open (see `docs/SECURITY-PLAN-HITL.md`, Task 9).

### Workstream 4: Refreshed UserInfo Claims (High)

#### Review evidence
`domain/service/OidcService.kt:225-250,287-307`; `presentation/auth/KbffOidcAuthenticationProvider.kt:172-187`. Refresh retains old UserInfo claims. If a host authorizes local routes from those claims, a removed role may remain effective until session expiry.

#### Objective
- [x] Prevent refreshed principals from retaining old UserInfo roles when UserInfo claims were present.

#### Affected files
- [x] `domain/service/OidcService.kt`, `presentation/auth/KbffOidcAuthenticationProvider.kt`, and OIDC and authentication tests.

#### Implementation steps
- [x] Fetch fresh UserInfo with the refreshed access token, validate its subject against the authenticated identity, and replace old UserInfo claims.
- [x] Fail the refresh when fresh UserInfo is unavailable or its subject does not match.
- [x] Document the effect on hosts that authorize local routes from UserInfo claims.

#### Test updates
- [x] Remove a role in the UserInfo response, refresh the session, and confirm the old role is absent.
- [x] Test a mismatched subject and unavailable UserInfo; confirm the refresh fails rather than retaining stale claims.

#### Done criteria
- [x] Refreshed sessions do not retain removed UserInfo roles, and UserInfo subject binding remains enforced.

Open: an application-level authorization test is still needed in a host that authorizes routes from UserInfo roles.

### Workstream 5: Bounded OIDC Response Reads (High)

#### Review evidence
`domain/service/OidcService.kt:323-336,462-475,528-561,624-658,695-713`. With the declared Ktor version, ordinary `get` and `post` calls save the response before the bounded reader runs. A compromised trusted provider endpoint can exhaust memory before rejection. See [Ktor's response implementation](https://github.com/ktorio/ktor/blob/3.6.3/ktor-client/ktor-client-core/common/src/io/ktor/client/statement/HttpStatement.kt#L197-L211).

#### Objective
- [x] Enforce response size limits before provider responses are buffered in memory.

#### Affected files
- [x] `domain/service/OidcService.kt` and OIDC service tests.

#### Implementation steps
- [x] Use scoped streaming requests for discovery, token, PAR, and UserInfo responses. Enforce the byte limit while reading, including error responses.
- [x] Stop reading and release or cancel the response when the limit is exceeded.

#### Test updates
- [x] Send an oversized chunked discovery response from a controlled provider. Verify consumption stops near the limit instead of after the full response.
- [x] Confirm normal responses still work and cancellation releases resources.

#### Done criteria
- [x] Provider responses are bounded during transfer, not only rejected after buffering. (Real-engine oversized streaming error-body tests for discovery, token `500`, PAR `400`, and UserInfo `500` are implemented and passing in `OidcServiceTest.kt`.)

### Workstream 6: Refresh Coordination (Medium)

#### Review evidence
`presentation/route/KbffProxyRoutes.kt:33-65,239-290`. Requests already registered with one coordinator share a refresh result. A late request can use a stale call-local session, and separate instances have separate coordinators. With single-use refresh tokens, this can cause failed refreshes or session loss.

#### Objective
- [ ] Prevent stale or concurrent refresh operations from losing a session or reusing a rotated refresh token.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, session storage implementations, and proxy integration tests.

#### Implementation steps
- [ ] Coordinate refresh across supported instances, reread authoritative session state under that coordination, and persist the result before releasing it.
- [ ] Use conditional writes and invalidation so stale requests cannot overwrite or delete newer session state.
- [x] Cache a successful local refresh result briefly and suppress immediate retries after a shared failure.

#### Test updates
- [x] Test a late request that registers after a successful refresh and reuses the cached result.
- [ ] Test two instances with a shared stateful store and a provider that uses single-use refresh tokens. Control response persistence order.
- [ ] Test refresh failure, short-lived results, and provider token-family revocation where supported.

#### Done criteria
- [ ] Supported concurrent refresh scenarios keep the session consistent and do not retry stale tokens or delete newer state across all supported instances.

Open: in Plan 6 (H-4), `kbffProxyRoutes` was wired to `KbffRefreshSessionStorage` (`readRefreshSnapshot`, `claimRefresh`, `commitRefresh`, `invalidateRefresh`), committing refreshed sessions to storage before forwarding upstream, and read-only routes no longer overwrite storage via unversioned `call.sessions.set(...)` (tested in `KbffProxyRoutesTest.kt`). However, the supplied store and coordinator remain local to one process; hosts still need a shared atomic production store and two-instance ordering tests for multiple instances with rotating refresh tokens (see `docs/SECURITY-PLAN-HITL.md`, Task 5).

### Workstream 7: Logout and Pending Login Transactions (Medium)

#### Review evidence
`presentation/route/KbffAuthRoutes.kt`. Logout and callback commit now use a process-local binding coordinator. A later callback cannot commit after logout revokes the binding on the same instance.

#### Objective
- [x] Prevent a login started before logout from creating a session after logout completes on the same instance.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, login transaction storage, and auth route tests.

#### Implementation steps
- [x] Bind pending login transactions to a revocable browser binding ID.
- [x] Revoke the binding on logout and atomically check it when committing a callback.

#### Test updates
- [x] Test that logout revocation blocks callback commit and that logout can invalidate a callback session that committed first.
- [x] Pause the full HTTP callback during token exchange, complete logout, then release it; confirm it cannot create a session. (Covered by `logout after a second login blocks an older callback still exchanging tokens` in `KbffAuthRoutesTest.kt`.)

#### Done criteria
- [ ] A callback from a transaction revoked by logout cannot establish a new session across all supported instances.

Open: callback/logout revocation is process-local. Use affinity for the full login flow until binding state is shared atomically.

### Workstream 8: Proxy Redirect Validation (Medium)

#### Review evidence
`presentation/route/KbffProxyRoutes.kt:475-480`. A location that begins with a slash followed by a backslash passes the relative-path check, but browsers can interpret it as an external redirect. Exploitation requires control of an upstream redirect.

#### Objective
- [ ] Prevent attacker-influenced upstream redirects from escaping the intended origin through ambiguous relative URLs.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt` and proxy redirect tests.

#### Implementation steps
- [x] Reject backslashes and other ambiguous redirect locations. Validate accepted locations with URL and endpoint-origin semantics.

#### Test updates
- [ ] Use a real browser to test a slash followed by a backslash and an external host, plus control characters and path-boundary cases.
- [x] Confirm permitted local redirects work and disallowed redirects are removed by route tests.

#### Done criteria
- [ ] Tested upstream redirects cannot use ambiguous URL syntax to escape the intended destination policy.

### Workstream 9: OIDC Deadlines (Medium)

#### Review evidence
`domain/service/OidcService.kt:417-435,464-468,725-750,819-820`. A trusted endpoint can send data slowly enough to avoid socket timeouts. Discovery callers can wait behind its mutex, and blocking JWKS reads can occupy threads. Zero JWKS timeouts mean no timeout.

#### Objective
- [x] Bound the total time spent on provider requests and JWKS reads.

#### Affected files
- [x] `domain/service/OidcService.kt`, OIDC timeout configuration, and OIDC service tests.

#### Implementation steps
- [x] Require positive timeout values and enforce total deadlines for OIDC requests and JWKS retrieval.
- [x] Cancel bounded JWKS reads after the deadline and prevent a stalled discovery request from holding other callers indefinitely.

#### Test updates
- [x] Use slow-trickle responses to test total deadlines for provider and JWKS requests.
- [x] Test cancellation, discovery coalescing, and rejection of zero or invalid timeout settings.

#### Done criteria
- [x] Slow or stalled provider requests terminate within the configured caller deadline; JWKS worker and cleanup pools have fixed bounds.

### Workstream 10: Proxy Admission and Upload Limits (Medium)

#### Review evidence
`presentation/route/KbffProxyRoutes.kt`. Refresh and request-body reading now run after concurrency admission and inside the operation deadline. Fixed-length and streamed bodies have a configured byte limit.

#### Objective
- [x] Bound the complete proxy operation, including refresh work and request uploads.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, proxy configuration, and real-engine proxy tests.

#### Implementation steps
- [x] Apply admission control and deadlines before refresh, and bound refresh waiters and repeated failed refresh attempts on one instance.
- [x] Add a request-body byte limit for declared-length and streamed uploads. Cancel upstream transfer on overflow.

#### Test updates
- [ ] Block refresh and issue concurrent requests. Check bounded work, timeout or rejection, cancellation, and permit release.
- [x] Test oversized fixed-length and chunked uploads with a real engine. Check forwarded bytes and cleanup. (Verified against embedded Netty + CIO in `KbffProxySecurityIntegrationTest.kt`: `netty proxy enforces request size limits on content-length, chunked, and concurrent uploads`; deployed host heap profiling remains tracked in `docs/SECURITY-PLAN-HITL.md`, Task 8.)

#### Done criteria
- [x] Configured limits cover refresh, proxy execution, and both forms of upload in route tests.

Open: exercise oversized uploads and blocked refresh work against the production HTTP engines. Accepted bodies are buffered up to `maxRequestBytes`; memory use scales with that limit and `maxConcurrentRequests`.

### Workstream 11: Logback Advisories (Medium)

#### Review evidence
`gradle/libs.versions.toml:9`; `build.gradle.kts:52`. The library previously declared Logback `1.6.10` in `implementation`; in Plan 6 (L-6), `logback-classic` (along with `ktor-server-netty` and `koin-ktor`) was moved to `testImplementation` so `kbff` no longer places Logback on a consuming app's runtime classpath (enforced by `BuildSecurityPolicyTest.kt`). The host's final resolved logging graph and configuration were not available.

#### Objective
- [x] Address the reviewed Logback advisories in the library runtime graph.

#### Affected files
- [x] `gradle/libs.versions.toml`, `build.gradle.kts`, dependency resolution policy, and host runtime configuration.

#### Implementation steps
- [x] Review [CVE-2026-9828](https://nvd.nist.gov/vuln/detail/CVE-2026-9828), [CVE-2026-13006](https://nvd.nist.gov/vuln/detail/CVE-2026-13006), and [CVE-2026-19880](https://nvd.nist.gov/vuln/detail/CVE-2026-19880) against current vendor guidance.
- [x] Select the latest stable Logback `1.6.10`, which is later than the `1.5.33` fix for CVE-2026-9828 and the `1.5.37` fix for CVE-2026-13006, and includes the `1.6.5` path-traversal fix recommended by Red Hat. (Moved to `testImplementation` in Plan 6 L-6.)

#### Test updates
- [x] Inspect the library's resolved runtime graph. `BuildSecurityPolicyTest.kt` confirms `logback-classic`, `ktor-server-netty`, and `koin-ktor` are excluded from `implementation`, and test runtime uses `logback-classic:1.6.10` without Janino.
- [ ] Verify the supported logging configuration with the selected dependency version in the consuming host.

#### Done criteria
- [x] The library's resolved runtime graph does not pull in a vulnerable Logback release (Logback `1.6.10` is test-only).

Open: inspect the consuming host's complete resolved graph and logging configuration (see `docs/SECURITY-PLAN-HITL.md`, Task 4). CVE-2026-13006 requires Janino and attacker control of configuration or environment; no host graph was available to verify that precondition.

### Workstream 12: Proxy Method Restrictions (Medium)

#### Review evidence
`presentation/route/KbffProxyRoutes.kt:110-136,363-395`. An authenticated non-browser client with a CSRF token could send `TRACE`; if the upstream reflects `Authorization` in its response, the caller can receive the server-held bearer token.

#### Objective
- [x] Prevent `TRACE`, `CONNECT`, and unlisted methods from reaching proxy upstreams.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, proxy configuration, and real-engine proxy tests.

#### Implementation steps
- [x] Define endpoint method allowlists and deny `TRACE`, `CONNECT`, and unsupported methods.
- [x] Document that downstream services must enforce resource authorization.

#### Test updates
- [x] Use route tests to confirm `TRACE` and `CONNECT` do not reach the configured upstream.
- [ ] Verify approved methods and the host's resource authorization with the production engines and upstream.

#### Done criteria
- [x] Unneeded methods cannot reach upstream in route tests, and approved methods follow the configured method policy.

Open: test real server/client intermediaries and verify each downstream resource authorization policy in the host.

The reviewed token disclosure requires an authenticated caller, a valid CSRF token when enabled, a client and intermediaries that permit `TRACE`, and an upstream that reflects `Authorization`. Browser `fetch` forbids `TRACE`; ordinary browser exploitation was not established.

### Workstream 13: Login Capacity Protection (Medium)

#### Review evidence
`presentation/route/KbffAuthRoutes.kt:29-30,45-103`. Abandoned anonymous login starts can fill the bounded transaction store and prevent legitimate logins until entries expire. Existing sessions have a separate quota.

#### Objective
- [ ] Keep anonymous login starts from exhausting capacity for legitimate logins.

#### Affected files
- [ ] `presentation/route/KbffAuthRoutes.kt`, login transaction storage, host admission controls, and auth route tests.

#### Implementation steps
- [ ] Set deployment-appropriate admission and rate limits for login starts, with capacity monitoring and configurable limits.
- [x] Keep login transaction capacity separate from authenticated-session capacity.

#### Test updates
- [x] Exercise abusive and independent legitimate clients together. Verify abandoned logins do not prevent legitimate starts under the documented limits. (Covered in `KbffAuthRoutesTest.kt`, including reverse-proxy `X-Forwarded-For` admission keying from Plan 6 H-6.)
- [ ] Verify expiry, recovery, monitoring, and the behavior at capacity in the deployed host/ingress.

#### Done criteria
- [ ] The documented deployment controls protect login availability under the tested abuse scenario.

Open: the library implements `LoginAdmissionController` with configurable `loginClientKeyResolver` (defaulting to `call.request.origin.remoteHost` for `ForwardedHeaders`/`XForwardedHeaders` compatibility) and tests abusive vs. legitimate clients together in `KbffAuthRoutesTest.kt`. Deployment-specific ingress rate limits and capacity monitoring remain open (see `docs/SECURITY-PLAN-HITL.md`, Task 8).

### Workstream 14: Consistent TLS Trust (Integration Gap)

#### Review evidence
`domain/service/OidcService.kt:59-72,725-736`. `sslCertificatePath` configures JWKS connections, not discovery, token, or UserInfo requests made through the supplied engine. Host engine configuration determines the trust and hostname verification for those requests.

#### Objective
- [ ] Apply the intended trust and hostname-verification policy to all OIDC transports.

#### Affected files
- [ ] `domain/service/OidcService.kt`, TLS configuration and host integration guidance, and OIDC integration tests.

#### Implementation steps
- [ ] Configure equivalent explicit trust and hostname verification for the supplied client engine and the JWKS transport, or use one appropriately configured transport.
- [x] Document that `sslCertificatePath` applies to JWKS connections and does not configure the supplied client engine.

#### Test updates
- [ ] Test discovery, token, PAR, UserInfo, and JWKS against a private-CA provider with the intended trust configuration.
- [ ] Confirm each transport rejects an untrusted CA and hostname mismatch.

#### Done criteria
- [ ] All tested OIDC endpoints use the documented trust policy and reject invalid peer identities.

### Workstream 15: HTTPS Configuration Test Accuracy (Integration Gap)

#### Review evidence
`src/test/kotlin/com/knowledgespike/feature/kbff/domain/model/KbffConfigurationSecurityTest.kt:47-80`. Some HTTPS tests omit required production fields, so validation may fail before it reaches the URL under test.

#### Objective
- [x] Ensure HTTPS configuration tests fail for the URL policy under test, not an unrelated missing field.

#### Affected files
- [x] `src/test/kotlin/com/knowledgespike/feature/kbff/domain/model/KbffConfigurationSecurityTest.kt`.

#### Implementation steps
- [x] Supply otherwise-valid production configuration to each HTTPS rejection test.
- [x] Assert the specific rejection associated with the URL under test.

#### Test updates
- [x] Verify insecure URLs are rejected for the expected reason and valid HTTPS controls pass.

#### Done criteria
- [x] The HTTPS tests establish the intended validation behavior without relying on unrelated configuration errors.

### Release Gate Checklist

- [ ] Workstreams 1–15 are complete, with implementation and verification evidence for each finding or an approved risk disposition.
- [x] Targeted session, authentication, OIDC, proxy, configuration, and dependency checks pass.
- [ ] Deployment tests cover a real HTTP engine, supported session stores, provider configuration, and any shared cache.
- [ ] Browser tests cover active content, redirects, and production session cookies.
- [x] Existing controls remain covered by the passing regression suite: one-time transactions, state, nonce and PKCE checks, server-side sessions, session-bound CSRF checks, configured proxy destinations, header filtering, disabled redirect following, and `no-store` responses.
- [ ] Production cookie settings, TLS, CORS, upstream authorization, rate limits, and shared-store behavior are verified.
- [x] Remaining risks and deployment assumptions are documented.
- [ ] Remaining risks and deployment assumptions are approved by the host owner.

### Traceability Matrix

- [ ] Review finding 1 -> Workstream 1 -> logout and rotation race evidence.
- [ ] Review finding 2 -> Workstream 2 -> active XML browser isolation evidence.
- [ ] Review finding 3 -> Workstream 3 -> sibling-domain cookie injection and migration evidence.
- [x] Review finding 4 -> Workstream 4 -> UserInfo role removal and subject binding evidence.
- [x] Review finding 5 -> Workstream 5 -> bounded provider response consumption evidence.
- [ ] Review finding 6 -> Workstream 6 -> late and multi-instance refresh coordination evidence.
- [ ] Review finding 7 -> Workstream 7 -> logout and pending callback race evidence.
- [x] Review finding 8 -> Workstream 8 -> redirect sanitizer rejects backslashes in route tests; browser evidence remains open.
- [x] Review finding 9 -> Workstream 9 -> slow-trickle deadline and cancellation evidence.
- [x] Review finding 10 -> Workstream 10 -> proxy admission and upload limit route-test evidence.
- [x] Review finding 11 -> Workstream 11 -> resolved library Logback version and advisory evidence.
- [x] Review finding 12 -> Workstream 12 -> method allowlist blocks denied methods in route tests.
- [ ] Review finding 13 -> Workstream 13 -> login admission and capacity evidence.
- [ ] TLS integration gap -> Workstream 14 -> cross-transport trust and hostname verification evidence.
- [x] HTTPS test gap -> Workstream 15 -> specific configuration rejection evidence.