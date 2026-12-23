### Security Remediation Plan 2

Derived from: the security review completed in this session
Last updated: `2026-12-23`

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [ ] Use this plan to address the findings from the latest security review.
- [ ] Work in the order below: Critical, High, Medium, then lower-priority hardening.
- [ ] Check off a task only after its implementation and verification are complete.
- [ ] Keep the existing security controls and test them as changes are made.
- [ ] Do not treat the completed tasks in `docs/SECURITY-PLAN.md` as evidence that the current configuration is safe.

### Execution Order & Milestones

- [x] Milestone 1 (Critical): Workstream 1 complete and verified.
- [ ] Milestone 2 (High): Workstreams 2–9 complete and verified.
- [ ] Milestone 3 (Medium): Workstreams 10–16 complete and verified.
- [ ] Milestone 4 (Hardening): Workstream 17 complete and verified.
- [ ] Milestone 5 (Release Gate): all findings have evidence and are ready for release.

Dependencies:

- [x] Establish server-side session storage before relying on server-side expiry, rotation, invalidation, or one-time login transactions.
- [ ] Coordinate proxy request-header, redirect, response-header, caching, and streaming changes so that each policy is tested together.
- [ ] Coordinate ID-token validation, identity binding, and login transaction changes before signing off the authentication flow.
- [ ] Check the resolved dependency graph and deployment configuration before selecting patched versions and completing the release gate.

### Workstream 1: Server-Side Session Protection (Critical)

#### Objective
- [ ] Prevent session forgery and keep tokens out of browser cookies.

#### Affected files
- [ ] `README.md` and the session setup used by host applications.
- [ ] `domain/model/KbffSession.kt` and `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [ ] Session storage implementations and session integration tests.

#### Implementation steps
- [x] Replace the documented client-side session example with server-side storage and an opaque session identifier.
- [x] Enforce safe session integration so tokens and claims are not stored in a browser-readable session payload.
- [x] Rotate the transport session identifier at authentication and invalidate the old server-side record.

#### Test updates
- [x] Reject tampered session cookies and unknown or invalidated session identifiers.
- [x] Confirm browser cookies contain no access tokens, refresh tokens, ID tokens, or claims.
- [x] Confirm the actual transport identifier changes at login and the old identifier no longer works.

#### Done criteria
- [x] The documented and supported production session setup uses opaque, protected identifiers and server-side session data.
- [x] Tests show that cookie tampering and reuse of the pre-login identifier cannot authenticate a user.

### Workstream 2: Proxy Credentials and Redirects (High)

#### Objective
- [x] Prevent browser credentials and spoofed identity headers from reaching upstream services or redirect destinations.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, `KbffProxyRoutesTest.kt`, and `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Use a request-header allowlist; remove browser cookies, CSRF headers, caller-supplied authorization, and untrusted forwarding or identity headers.
- [x] Set exactly one upstream `Authorization` header using the session bearer token.
- [x] Disable automatic redirects, or validate every hop against an explicit destination policy and strip credentials as appropriate.

#### Test updates
- [x] Use a real HTTP engine to inspect upstream and redirect-hop headers, including multiple incoming authorization values.
- [x] Test same-host, cross-host, insecure downgrade, and internal-address redirects under the supported client configurations.

#### Done criteria
- [x] Browser credentials do not reach upstream or redirect destinations, and redirects cannot bypass the destination policy.

### Workstream 3: Proxy Path Boundaries (High)

#### Objective
- [x] Keep proxied requests within the configured upstream base path.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt` and `KbffProxySecurityIntegrationTest.kt`.

#### Implementation steps
- [x] Read proxy path segments from path-only parameters, not merged query and path parameters.
- [x] Validate and encode each segment; reject dot segments, embedded separators, and ambiguous encodings.

#### Test updates
- [x] Test query parameters named `proxy`, repeated values, dot segments, encoded separators, and traversal against an upstream that normalizes paths.
- [x] Confirm valid paths and query parameters retain their intended semantics.

#### Done criteria
- [x] A request cannot use path or query input to escape the configured base path.

### Workstream 4: Fail-Closed ID-Token Validation (High)

#### Objective
- [x] Establish an authenticated session only after successful OIDC identity validation.

#### Affected files
- [x] `domain/service/OidcService.kt`, `presentation/route/KbffAuthRoutes.kt`, and their tests.

#### Implementation steps
- [x] Require an ID token and the expected nonce for the initial token exchange.
- [x] Propagate validation errors and do not store tokens or create an authenticated session when validation fails.
- [x] Apply explicit refresh-specific rules rather than requiring an initial-login ID token on every refresh.

#### Test updates
- [x] Reject missing, malformed, expired, wrong-issuer, wrong-audience, wrong-nonce, and invalid-signature ID tokens.
- [x] Confirm a valid ID token and nonce create the expected session, and invalid responses do not.
- [x] Check that missing and blank nonces stop token exchange; verify callback rejection and refresh response handling.

#### Done criteria
- [x] No initial login succeeds without a valid ID token and nonce.

### Workstream 5: Reliable Local Logout (High)

#### Objective
- [ ] End the local session even when provider logout cannot be started.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, session storage integration, and auth route tests.

#### Implementation steps
- [x] Invalidate the local server-side session regardless of provider logout URL generation or discovery failure.
- [x] Report provider logout failure separately from the local logout result.

#### Test updates
- [x] Simulate provider discovery and logout URL failures; confirm the local session and its old identifier no longer work.
- [x] Test successful local and provider logout paths.

#### Done criteria
- [x] Provider availability cannot prevent local session invalidation.

### Workstream 6: Session Lifetime and Fixation (High)

#### Objective
- [x] Limit session lifetime and prevent reuse of a pre-authentication session identifier.

#### Affected files
- [x] `presentation/auth/KbffOidcAuthenticationProvider.kt`, session storage, auth routes, and their tests.

#### Implementation steps
- [x] Enforce server-side idle and absolute session expiry.
- [x] Define and enforce token expiry, refresh, and local revocation behavior for protected routes.
- [x] Rotate the transport identifier and invalidate the old record when authentication succeeds, as required by Workstream 1.

#### Test updates
- [x] Reject idle-expired, absolute-expired, and otherwise invalid sessions; test token expiry and refresh behavior.
- [x] Verify that the pre-login transport identifier cannot access the authenticated session after rotation.

#### Done criteria
- [x] Expired or invalidated sessions cannot authenticate requests, and successful login does not retain the pre-login transport identifier.

### Workstream 7: Authenticated Response Caching (High)

#### Objective
- [ ] Prevent shared caches and browsers from storing authenticated responses by default.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, `presentation/route/KbffAuthRoutes.kt`, and their tests.

#### Implementation steps
- [ ] Set `Cache-Control: no-store` on authenticated proxy responses and `/bff/user` by default.
- [ ] Allow any exception only through an explicit, reviewed cache policy.

#### Test updates
- [ ] Check cache headers when the upstream supplies public, private, or no cache directives.
- [ ] Exercise two sessions through the deployed shared-cache configuration and confirm responses are not shared.

#### Done criteria
- [ ] Authenticated responses are not stored or shared under the default policy.

### Workstream 8: Vulnerable Dependencies (High)

#### Objective
- [ ] Remove affected dependency versions from the deployed runtime graph.

#### Affected files
- [ ] `gradle/libs.versions.toml`, `build.gradle.kts`, and dependency verification or scan configuration.

#### Implementation steps
- [ ] Check [CVE-2026-123317](https://nvd.nist.gov/vuln/detail/CVE-2026-123317) and [CVE-2026-142046](https://nvd.nist.gov/vuln/detail/CVE-2026-142046), and upgrade Ktor to a supported patched release, such as `3.6.2` or later if still appropriate.
- [ ] Check [CVE-2026-42580](https://github.com/advisories/GHSA-m4cv-j2px-7723) and update affected transitive dependencies, including Netty where applicable.
- [ ] Scan the resolved runtime dependency graph; do not assume declared versions are the versions deployed.

#### Test updates
- [ ] Test the host application's session and authentication configuration with the upgraded dependencies.
- [ ] Record the resolved versions and scan results, including the disposition of each relevant advisory.

#### Done criteria
- [ ] The deployed runtime graph has no unaddressed relevant findings from the reviewed advisories.

### Workstream 9: Bounded Memory Use (High)

#### Objective
- [ ] Bound session storage and proxy resource use under load.

#### Affected files
- [ ] `data/repository/InMemoryKbffSessionStorage.kt`, `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffProxyRoutes.kt`, and their tests.

#### Implementation steps
- [ ] Add expiry and size limits to the supplied in-memory session store, including anonymous login sessions.
- [ ] Stream proxy responses without buffering the full body and enforce size, time, and concurrency limits.
- [ ] Propagate cancellation and release resources when a client disconnects or a limit is reached.

#### Test updates
- [ ] Exercise repeated anonymous logins and confirm expired sessions are removed and configured bounds hold.
- [ ] Exercise large, slow, and concurrent upstream responses; check memory bounds, limits, and cancellation.

#### Done criteria
- [ ] Configured session and proxy limits prevent unbounded resource growth in the tested scenarios.

### Workstream 10: Logout CSRF Token Exposure (Medium)

#### Objective
- [ ] Keep CSRF tokens out of logout URLs.

#### Affected files
- [ ] `presentation/route/KbffAuthRoutes.kt`, client integration documentation, and auth route tests.

#### Implementation steps
- [ ] Replace GET logout with a CSRF-protected POST and remove secrets from logout URLs.
- [ ] Update the browser integration contract and examples to use the POST flow.

#### Test updates
- [ ] Reject missing, incorrect, and stale CSRF tokens; accept the current session token.
- [ ] Inspect generated URLs and logs to confirm they contain no CSRF token.

#### Done criteria
- [ ] Logout requires the session-bound CSRF token without placing it in a URL.

### Workstream 11: OIDC Discovery and Identity Binding (Medium)

#### Objective
- [ ] Bind discovery metadata, UserInfo, and refreshed identity to the expected issuer and authenticated subject.

#### Affected files
- [ ] `domain/service/OidcService.kt`, its configuration, and `OidcServiceTest.kt`.

#### Implementation steps
- [ ] Compare discovery metadata issuer with the separately configured expected issuer.
- [ ] Require HTTPS and an explicit endpoint and redirect trust policy, including any permitted cross-host endpoints.
- [ ] Require UserInfo `sub` to match the validated ID-token subject.
- [ ] Bind refreshed identity to the original validated identity and reject mismatched issuer, subject, or audience.

#### Test updates
- [ ] Reject mismatched issuers, insecure or disallowed endpoints, and missing or mismatched UserInfo subjects.
- [ ] Test valid refresh responses and reject refresh identity mismatches.

#### Done criteria
- [ ] Discovery and identity responses are accepted only when they satisfy the configured trust and identity bindings.

### Workstream 12: Explicit Client Authentication (Medium)

#### Objective
- [ ] Prevent a confidential client from silently retrying without authentication.

#### Affected files
- [ ] `domain/service/OidcService.kt`, client configuration, and `OidcServiceTest.kt`.

#### Implementation steps
- [ ] Configure the client-authentication method explicitly and fail closed when it fails.
- [ ] Allow public-client operation only as an explicit configuration choice.

#### Test updates
- [ ] Confirm confidential-client authentication failures do not trigger a public-client retry for token exchange or refresh.
- [ ] Confirm explicitly configured public clients use their intended method.

#### Done criteria
- [ ] A confidential client never silently downgrades to unauthenticated operation.

### Workstream 13: Claim and Diagnostic Data Exposure (Medium)

#### Objective
- [ ] Limit browser-visible claims and remove sensitive values from logs and error responses.

#### Affected files
- [ ] `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffProxyRoutes.kt`, `domain/service/OidcService.kt`, and their tests.

#### Implementation steps
- [ ] Expose only an explicit allowlist of claims to browser code and reserve BFF-owned claim names.
- [ ] Remove state, query values, token fragments, and full provider error responses from logs; use sanitized event data.
- [ ] Return generic public errors instead of sensitive request or provider details.

#### Test updates
- [ ] Use sentinel secrets and sensitive claims to check browser responses, error responses, and logs.
- [ ] Confirm approved claims remain available and reserved claim names cannot be overridden.

#### Done criteria
- [ ] Browser responses contain only approved claims, and logs and public errors contain no tested secrets or sensitive query values.

### Workstream 14: Active Upstream Content (Medium)

#### Objective
- [ ] Prevent untrusted upstream content from executing with BFF-origin privileges.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt`, host security-header configuration, and proxy tests.

#### Implementation steps
- [ ] Isolate untrusted content on another origin, restrict content types, or force downloads under an explicit policy.
- [ ] Apply an appropriate BFF content security policy in the deployed host.

#### Test updates
- [ ] Test controlled HTML and SVG responses using the deployed headers and browser behavior.

#### Done criteria
- [ ] Untrusted active content cannot execute with BFF-origin privileges under the supported deployment policy.

### Workstream 15: One-Time Login Transactions (Medium)

#### Objective
- [ ] Preserve authenticated sessions during login and consume each login transaction once.

#### Affected files
- [ ] `presentation/route/KbffAuthRoutes.kt`, `domain/service/OidcService.kt`, session storage, and auth route tests.

#### Implementation steps
- [ ] Store the login transaction separately from the authenticated session so login setup failure does not replace it.
- [ ] Atomically consume the server-side transaction and clear state, verifier, and nonce after use.

#### Test updates
- [ ] Test login while authenticated, including authorization setup failure.
- [ ] Test repeated and concurrent callbacks and confirm only one can consume the transaction or reach token exchange.

#### Done criteria
- [ ] Login setup preserves the existing authenticated session, and a login transaction cannot be reused.

### Workstream 16: Proxy HTTP Handling (Medium)

#### Objective
- [ ] Handle proxy framing, response headers, failures, and cancellation safely.

#### Affected files
- [ ] `presentation/route/KbffProxyRoutes.kt` and `KbffProxyRoutesTest.kt`.

#### Implementation steps
- [ ] Filter hop-by-hop and framing headers, including headers named by `Connection`, and let the HTTP engine frame requests.
- [ ] Define a safe response-header policy that preserves required status-specific headers.
- [ ] Map HTTP client failures to controlled responses without swallowing cancellation.

#### Test updates
- [ ] Use a real engine to test chunked uploads, redirects, upstream errors, and cancellation.
- [ ] Test required headers for responses such as `401`, `405`, `429`, and `206`, including supported client error settings.

#### Done criteria
- [ ] Proxy requests and responses follow the defined header and error policies without leaking unsafe headers or breaking required HTTP behavior.

### Workstream 17: Lower-Priority Hardening

#### Objective
- [ ] Strengthen endpoint policy, build integrity, and safe-method assumptions.

#### Affected files
- [ ] `domain/model/KbffConfiguration.kt` and configuration tests.
- [ ] `.github/workflows/build.yml` and `gradle/wrapper/gradle-wrapper.properties`.
- [ ] Proxy configuration, integration documentation, and proxy tests.

#### Implementation steps
- [ ] Require HTTPS and an explicit destination policy for production OIDC and proxy endpoints.
- [ ] Pin CI actions to immutable references, reduce job permissions, and add a Gradle distribution checksum.
- [ ] Confirm proxied `GET`, `HEAD`, and `OPTIONS` operations are safe, or restrict methods per endpoint.

#### Test updates
- [ ] Reject insecure production endpoint configuration and disallowed destinations.
- [ ] Verify pinned actions, CI permissions, and the Gradle wrapper checksum.
- [ ] Enumerate proxied safe methods and test cross-site requests against any upstream operation that changes state.

#### Done criteria
- [ ] Production endpoint and build policies are enforced, and CSRF-exempt methods cannot change state through supported proxy routes.

### Release Gate Checklist

- [ ] Workstreams 1–17 are complete, with implementation and verification evidence for each finding.
- [ ] Targeted session, authentication, OIDC, proxy, configuration, and dependency checks pass.
- [ ] Deployment tests cover a real HTTP engine, the supported session store, provider configuration, and any shared cache.
- [ ] Existing controls remain effective: state, nonce, and PKCE generation; callback state checks; session-bound CSRF checks; and configured proxy destinations.
- [ ] The host installs and verifies the required security headers and content security policy.
- [ ] Any exceptions, remaining risks, and deployment-specific assumptions are documented and approved.

### Traceability Matrix

- [ ] Review finding 1 -> Workstream 1 -> session storage, cookie tampering, and identifier rotation evidence.
- [ ] Review finding 2 -> Workstream 2 -> upstream and redirect credential isolation evidence.
- [ ] Review finding 3 -> Workstream 3 -> path boundary and query collision evidence.
- [ ] Review finding 4 -> Workstream 4 -> ID-token and nonce rejection evidence.
- [x] Review finding 5 -> Workstream 5 -> local logout under provider failure evidence.
- [x] Review finding 6 -> Workstream 6 -> session expiry and transport identifier rotation evidence.
- [ ] Review finding 7 -> Workstream 7 -> authenticated cache isolation evidence.
- [ ] Review finding 8 -> Workstream 8 -> resolved dependency scan and upgrade evidence.
- [ ] Review finding 9 -> Workstream 9 -> bounded session and proxy resource evidence.
- [ ] Review finding 10 -> Workstream 10 -> POST logout and CSRF token non-disclosure evidence.
- [ ] Review finding 11 -> Workstream 11 -> issuer, endpoint, and subject binding evidence.
- [ ] Review finding 12 -> Workstream 12 -> client-authentication downgrade rejection evidence.
- [ ] Review finding 13 -> Workstream 13 -> claim filtering and sanitized diagnostic evidence.
- [ ] Review finding 14 -> Workstream 14 -> active-content isolation evidence.
- [ ] Review finding 15 -> Workstream 15 -> preserved session and one-time transaction evidence.
- [ ] Review finding 16 -> Workstream 16 -> HTTP header, error, and cancellation evidence.
- [ ] Lower-priority recommendations -> Workstream 17 -> endpoint, build integrity, and safe-method evidence.