### Security Remediation Plan 2

Derived from: the security review completed in this session
Last updated: `2026-12-28`

Paths beginning with `domain/`, `data/`, or `presentation/` are relative to `src/main/kotlin/com/knowledgespike/feature/kbff/`. Other paths are relative to the project root. Test file names refer to matching packages under `src/test/kotlin`.

### Purpose & Inputs

- [ ] Use this plan to address the findings from the latest security review.
- [ ] Work in the order below: Critical, High, Medium, then lower-priority hardening.
- [ ] Check off a task only after its implementation and verification are complete.
- [ ] Keep the existing security controls and test them as changes are made.
- [ ] Do not treat the completed tasks in `docs/SECURITY-PLAN.md` as evidence that the current configuration is safe.

### Execution Order & Milestones

- [x] Milestone 1 (Critical): Workstream 1 complete and verified.
- [ ] Milestone 2 (High): Workstreams 2–9 implementation is complete; deployment cache testing remains.
- [ ] Milestone 3 (Medium): Workstreams 10–16 implementation is complete; host and browser verification remains.
- [ ] Milestone 4 (Hardening): Workstream 17 implementation is complete; host safe-method verification remains.
- [ ] Milestone 5 (Release Gate): all findings have evidence and are ready for release.

Dependencies:

- [x] Establish server-side session storage before relying on server-side expiry, rotation, invalidation, or one-time login transactions.
- [x] Coordinate proxy request-header, redirect, response-header, caching, and streaming changes so that each policy is tested together.
- [x] Coordinate ID-token validation, identity binding, and login transaction changes before signing off the authentication flow.
- [ ] Check the resolved dependency graph and deployment configuration before selecting patched versions and completing the release gate.

### Workstream 1: Server-Side Session Protection (Critical)

#### Objective
- [x] Prevent session forgery and keep tokens out of browser cookies. (Plan 6 H-8 also enforces production `__Host-`, `Secure`, `HttpOnly`, `Path=/`, `domain == null`, and `SameSite=Lax|Strict` cookie attributes and storage consistency at startup.)

#### Affected files
- [x] `README.md` and the session setup used by host applications.
- [x] `domain/model/KbffSession.kt` and `presentation/auth/KbffOidcAuthenticationProvider.kt`.
- [x] Session storage implementations and session integration tests.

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
- [x] `presentation/route/KbffProxyRoutes.kt`, `KbffProxyRoutesTest.kt`, and `KbffProxySecurityIntegrationTest.kt`.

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
- [x] End the local session even when provider logout cannot be started.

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
- [x] Prevent shared caches and browsers from storing authenticated responses by default.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, `presentation/route/KbffAuthRoutes.kt`, and their tests.

#### Implementation steps
- [x] Set `Cache-Control: no-store` on authenticated proxy responses and `/bff/user` by default.
- [x] Allow any exception only through an explicit, reviewed cache policy.

#### Test updates
- [x] Check cache headers when the upstream supplies public, private, or no cache directives.
- [ ] Exercise two sessions through the deployed shared-cache configuration and confirm responses are not shared. (See `docs/SECURITY-PLAN-HITL.md`, Task 10; Plan 6 H-7 also added `Cache-Control: no-store` to `/bff/login`, `/signin-oidc`, and provider CSRF `403` responses.)

#### Done criteria
- [x] Authenticated responses are not stored or shared under the default policy.

### Workstream 8: Vulnerable Dependencies (High)

#### Objective
- [x] Remove affected dependency versions from the resolved runtime graph.

#### Affected files
- [x] `gradle/libs.versions.toml`, `build.gradle.kts`, and dependency resolution policy.

#### Implementation steps
- [x] Check [CVE-2026-123317](https://nvd.nist.gov/vuln/detail/CVE-2026-123317) and [CVE-2026-142046](https://nvd.nist.gov/vuln/detail/CVE-2026-142046), and upgrade Ktor to a supported patched release, such as `3.6.2` or later if still appropriate.
- [x] Check [CVE-2026-42580](https://github.com/advisories/GHSA-m4cv-j2px-7723) and update affected transitive dependencies, including Netty where applicable.
- [x] Inspect Ktor and Netty versions in the resolved runtime graph; do not assume declared versions are the versions deployed.

#### Test updates
- [x] Test the library's session and authentication configuration with the upgraded dependencies.
- [x] Record the resolved versions and advisory dispositions.

#### Done criteria
- [x] The resolved library runtime graph has no unaddressed findings from the reviewed advisories. (Plan 6 L-6 also moved `ktor-server-netty`, `logback-classic`, and `koin-ktor` to `testImplementation`, removing Netty from the library runtime classpath; consuming host dependency scans remain tracked in `docs/SECURITY-PLAN-HITL.md`, Task 4.)

### Workstream 9: Bounded Memory Use (High)

#### Objective
- [x] Bound session storage and proxy resource use under load.

#### Affected files
- [x] `data/repository/InMemoryKbffSessionStorage.kt`, `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffProxyRoutes.kt`, configuration, and tests.

#### Implementation steps
- [x] Add expiry and size limits to the supplied in-memory session store, including anonymous login sessions.
- [x] Stream proxy responses without buffering the full body and enforce size, time, and concurrency limits.
- [x] Propagate cancellation and release resources when a client disconnects or a limit is reached.

#### Test updates
- [x] Exercise repeated anonymous logins and confirm expired sessions are removed and configured bounds hold.
- [x] Exercise large, slow, and concurrent upstream responses; check memory bounds, limits, and cancellation.

#### Done criteria
- [x] Configured session and proxy limits prevent unbounded resource growth in the tested scenarios.

### Workstream 10: Logout CSRF Token Exposure (Medium)

#### Objective
- [x] Keep CSRF tokens out of logout URLs.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, client integration documentation, and auth route tests.

#### Implementation steps
- [x] Replace GET logout with a CSRF-protected POST and remove secrets from logout URLs.
- [x] Update the browser integration contract and examples to use the POST flow.

#### Test updates
- [x] Reject missing, incorrect, and stale CSRF tokens; accept the current session token.
- [x] Inspect generated URLs and logout diagnostics to confirm they contain no CSRF token.

#### Done criteria
- [x] Logout requires the session-bound CSRF token without placing it in a URL.

### Workstream 11: OIDC Discovery and Identity Binding (Medium)

#### Objective
- [x] Bind discovery metadata, UserInfo, and refreshed identity to the expected issuer and authenticated subject.

#### Affected files
- [x] `domain/service/OidcService.kt`, `domain/model/KbffConfiguration.kt`, and OIDC/auth route tests.

#### Implementation steps
- [x] Compare discovery metadata issuer with the separately configured expected issuer.
- [x] Require HTTPS and an explicit endpoint and redirect trust policy, including any permitted cross-host endpoints.
- [x] Require UserInfo `sub` to match the validated ID-token subject.
- [x] Bind refreshed identity to the original validated identity and reject mismatched issuer, subject, or audience.

#### Test updates
- [x] Reject mismatched issuers, insecure or disallowed endpoints, and missing or mismatched UserInfo subjects.
- [x] Test valid refresh responses and reject refresh identity mismatches.

#### Done criteria
- [x] Discovery and identity responses are accepted only when they satisfy the configured trust and identity bindings.

### Workstream 12: Explicit Client Authentication (Medium)

#### Objective
- [x] Prevent a confidential client from silently retrying without authentication.

#### Affected files
- [x] `domain/service/OidcService.kt`, `domain/model/KbffConfiguration.kt`, and `OidcServiceTest.kt`.

#### Implementation steps
- [x] Configure the client-authentication method explicitly and fail closed when it fails.
- [x] Allow public-client operation only as an explicit configuration choice.

#### Test updates
- [x] Confirm confidential-client authentication failures do not trigger a public-client retry for token exchange or refresh.
- [x] Confirm explicitly configured public clients use their intended method.

#### Done criteria
- [x] A confidential client never silently downgrades to unauthenticated operation.

### Workstream 13: Claim and Diagnostic Data Exposure (Medium)

#### Objective
- [x] Limit browser-visible claims and remove sensitive values from logs and error responses.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, `presentation/route/KbffProxyRoutes.kt`, `domain/service/OidcService.kt`, configuration, and tests.

#### Implementation steps
- [x] Expose only an explicit allowlist of claims to browser code and reserve BFF-owned claim names.
- [x] Remove state, query values, token fragments, and full provider error responses from logs; use sanitized event data.
- [x] Return generic public errors instead of sensitive request or provider details.

#### Test updates
- [x] Use sentinel secrets and sensitive claims to check browser responses, error responses, and logs.
- [x] Confirm approved claims remain available and reserved claim names cannot be overridden.

#### Done criteria
- [x] Browser responses contain only approved claims, and logs and public errors contain no tested secrets or sensitive query values.

### Workstream 14: Active Upstream Content (Medium)

#### Objective
- [x] Prevent untrusted upstream content from executing with BFF-origin privileges under the library response policy.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, host security-header guidance, and proxy tests.

#### Implementation steps
- [x] Force active HTML, XHTML, and SVG responses to download and apply a sandbox CSP and `nosniff`.
- [x] Document the required deployed host header and browser verification.

#### Test updates
- [x] Test controlled HTML and SVG responses and verify attachment, sandbox CSP, and `nosniff` headers at the BFF response.
- [ ] Verify the deployed host's headers and browser behavior. (Local headless Chrome 159 is verified in `KbffProxySecurityIntegrationTest.kt` and Plan 6 M-8 moved `installKbffSecurityHeaders` to `ApplicationSendPipeline.Before`; deployed host headers and non-Chrome browsers remain open — see `docs/SECURITY-PLAN-HITL.md`, Task 10.)

#### Done criteria
- [x] The library response policy prevents the tested untrusted active content from executing with BFF-origin privileges.

### Workstream 15: One-Time Login Transactions (Medium)

#### Objective
- [x] Preserve authenticated sessions during login and consume each login transaction once.

#### Affected files
- [x] `presentation/route/KbffAuthRoutes.kt`, session storage, and auth route tests.

#### Implementation steps
- [x] Store the login transaction separately from the authenticated session so login setup failure does not replace it.
- [x] Atomically consume the server-side transaction and clear state, verifier, and nonce after use.

#### Test updates
- [x] Test login while authenticated, including authorization setup failure.
- [x] Test repeated and concurrent callbacks and confirm only one can consume the transaction or reach token exchange.

#### Done criteria
- [x] Login setup preserves the existing authenticated session, and a login transaction cannot be reused.

### Workstream 16: Proxy HTTP Handling (Medium)

#### Objective
- [x] Handle proxy framing, response headers, failures, and cancellation safely.

#### Affected files
- [x] `presentation/route/KbffProxyRoutes.kt`, proxy route tests, and proxy integration tests.

#### Implementation steps
- [x] Filter hop-by-hop and framing headers, including headers named by `Connection`, and let the HTTP engine frame requests.
- [x] Define a safe response-header policy that preserves required status-specific headers.
- [x] Map HTTP client failures to controlled responses without swallowing cancellation.

#### Test updates
- [x] Use a real engine to test chunked uploads, redirects, upstream errors, and cancellation.
- [x] Test required headers for responses such as `401`, `405`, `429`, and `206`, including client `expectSuccess` behavior. (Plan 6 M-7 intentionally strips upstream `WWW-Authenticate` and `Expires` headers from proxied responses to prevent Basic-Auth phishing, diagnostic leakage, and HTTP/1.0 cache conflicts.)

#### Done criteria
- [x] Proxy requests and responses follow the defined header and error policies without leaking unsafe headers or breaking required HTTP behavior.

### Workstream 17: Lower-Priority Hardening

#### Objective
- [x] Strengthen endpoint policy, build integrity, and safe-method assumptions.

#### Affected files
- [x] `domain/model/KbffConfiguration.kt` and configuration tests.
- [x] `.github/workflows/build.yml` and `gradle/wrapper/gradle-wrapper.properties`.
- [x] Proxy configuration, integration documentation, and proxy tests.

#### Implementation steps
- [x] Require HTTPS and an explicit destination policy for production OIDC and proxy endpoints.
- [x] Pin CI actions to immutable references, reduce job permissions, and add a Gradle distribution checksum.
- [x] Allow proxied `GET` and `HEAD` by default; keep `OPTIONS` opt-in, and support an explicit endpoint opt-out for both defaults.

#### Test updates
- [x] Reject insecure production endpoint configuration and disallowed destinations.
- [x] Verify pinned actions, CI permissions, and the Gradle wrapper checksum.
- [x] Confirm default GET and HEAD forwarding, explicit opt-out, and default rejection of OPTIONS.
- [ ] Verify each host-approved safe method against state-changing upstream operations. (See `docs/SECURITY-PLAN-HITL.md`, Task 7.)

#### Done criteria
- [ ] Production endpoint and build policies are enforced, and all host-approved CSRF-exempt methods are verified safe.

### Release Gate Checklist

- [ ] Workstreams 1–17 are complete, with implementation and verification evidence for each finding. (Library implementation is complete; remaining open checks are host/deployment items in Workstreams 7, 14, and 17.)
- [x] Targeted session, authentication, OIDC, proxy, configuration, and dependency checks pass. (Full library suite: 269 tests, 0 failures; consuming host dependency graph scan remains open in `docs/SECURITY-PLAN-HITL.md`, Task 4.)
- [ ] Deployment tests cover a real HTTP engine, the supported session store, provider configuration, and any shared cache. (See `docs/SECURITY-PLAN-HITL.md`, Tasks 5, 6, and 10.)
- [x] Existing controls remain effective: state, nonce, and PKCE generation; callback state checks; session-bound CSRF checks; and configured proxy destinations.
- [ ] The host installs and verifies the required security headers and content security policy. (See `docs/SECURITY-PLAN-HITL.md`, Task 10.)
- [ ] Any exceptions, remaining risks, and deployment-specific assumptions are documented and approved.

### Traceability Matrix

- [x] Review finding 1 -> Workstream 1 -> session storage, cookie tampering, and identifier rotation evidence.
- [x] Review finding 2 -> Workstream 2 -> upstream and redirect credential isolation evidence.
- [x] Review finding 3 -> Workstream 3 -> path boundary and query collision evidence.
- [x] Review finding 4 -> Workstream 4 -> ID-token and nonce rejection evidence.
- [x] Review finding 5 -> Workstream 5 -> local logout under provider failure evidence.
- [x] Review finding 6 -> Workstream 6 -> session expiry and transport identifier rotation evidence.
- [x] Review finding 7 -> Workstream 7 -> authenticated cache isolation evidence.
- [x] Review finding 8 -> Workstream 8 -> resolved dependency checks and upgrade evidence.
- [x] Review finding 9 -> Workstream 9 -> bounded session and proxy resource evidence.
- [x] Review finding 10 -> Workstream 10 -> POST logout and CSRF token non-disclosure evidence.
- [x] Review finding 11 -> Workstream 11 -> issuer, endpoint, and subject binding evidence.
- [x] Review finding 12 -> Workstream 12 -> client-authentication downgrade rejection evidence.
- [x] Review finding 13 -> Workstream 13 -> claim filtering and sanitized diagnostic evidence.
- [x] Review finding 14 -> Workstream 14 -> active-content isolation evidence.
- [x] Review finding 15 -> Workstream 15 -> preserved session and one-time transaction evidence.
- [x] Review finding 16 -> Workstream 16 -> HTTP header, error, and cancellation evidence.
- [ ] Lower-priority recommendations -> Workstream 17 -> endpoint, build integrity, and safe-method evidence.