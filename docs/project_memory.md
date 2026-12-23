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