# KBFF Security Review

Date: 2026-12-31

## Overall risk and scope

I found no Critical or High issues. The core authentication path is well defended: login correlation, ID-token validation, session rotation, CSRF, and proxy destination and header controls all held up when I traced the full request lifecycles. The real weaknesses are availability problems in the default stores, plus one CSRF-hardening gap on the proxy.

**What I reviewed:** every production file under `src/main` (15 files), `build.gradle.kts`, `gradle/libs.versions.toml` and `gradle.lockfile`. I used the README and tests only as leads. I ran reproductions in a **scratch copy** of the repository; no tracked files were changed.

---

## Confirmed findings

### M1 — Medium: unauthenticated clients can block all new logins (reproduced)

- **Where:**
  - `KbffAuthRoutes.kt` L41–46: the defaults are 1,000 pending transactions, 10 login starts per minute per client, and a 5-minute lifetime.
  - L137: the global cap in `LoginBindingCoordinator.register`.
  - L367–376: the default `loginTransactionStorage` is `InMemoryKbffSessionStorage(maxSessions = 1000)`, and the client key is `request.origin.remoteHost`.
  - L400 → L450 → L459: the call path in `GET /bff/login`.
- **Attacker:** anyone on the internet. No account or cookies are needed.
- **How it works:**
  1. Each `GET /bff/login` stores a pending transaction for 5 minutes.
  2. One client can start 10 logins per minute, so it can hold about 50 pending transactions.
  3. About 20 source addresses (for example, a few addresses from one IPv6 /64) can keep all 1,000 slots full.
  4. Every real user then gets `503` from `/bff/login`.
- **Related behaviour:**
  - The admission controller also refuses new clients once it tracks 10,000 keys (L79).
  - Behind a reverse proxy without trusted forwarded headers, every user shares one `remoteHost` key. The whole site is then limited to 10 login starts per minute, even with no attacker.
- **Trust boundary crossed:** the browser is untrusted, but it controls shared server capacity.
- **Production applicability:** production requires a custom `loginCoordinator` (L346). However, the 1,000-slot in-memory transaction store stays the default unless the host overrides it. The README documents the cap but not the abuse.
- **Evidence:**
  - Reproduced: 100 simulated client keys × 10 requests produced 1,000 accepted redirects.
  - The next client, from a fresh address, received `503 Service Unavailable`.
- **Fix:**
  - Avoid holding server-side state before the browser proves it can keep cookies, or give each client a fixed share of capacity instead of one shared pool.
  - Group IPv6 client keys by /64.
  - Make transaction capacity and lifetime configurable, and require an explicit `loginTransactionStorage` and `loginClientKeyResolver` in production.
  - Log a warning when capacity is exhausted.
- **Regression tests:**
  - N clients filling the pool must not block an unrelated client (or must fail only that client's bucket).
  - IPv6 addresses in one /64 share one bucket.
  - Negative case: one client is still limited to its 10 starts per window.

### L1 — Low: in-memory revocation records never expire, so new sessions are blocked permanently (reproduced)

- **Where:** `InMemoryKbffSessionStorage.kt`
  - L33: the `revocationRetentionMillis` parameter is accepted but **never used**.
  - L54: `revokedSessionIds` is never pruned.
  - L69–79 and L124–126: once 10,000 revocation records exist (`max(maxSessions*4, 10_000)`), every new session write throws `SessionCapacityExceededException`.
- **Attacker:** any user with a valid identity-server account. Each login or logout cycle adds one revocation record, so roughly 10,000 cycles block all new sessions until the process restarts.
- **Mitigation:** the class's documentation and the README say the store is for development and tests. However, the README's main setup example uses it, and nothing stops it in production.
- **Evidence:** reproduced. With `maxRevokedSessionIds = 3` and a retention of 1 second, after the clock moves forward one day, `write("fresh-session")` still fails. An existing test (`revocation capacity fails closed instead of evicting old tombstones`) confirms that failing closed is intentional, but the unused retention parameter is not.
- **Fix:**
  - Store a timestamp with each revocation record and prune records older than `max(retention, absolute session lifetime)`. This is safe because those session IDs cannot be valid any more.
  - Otherwise, remove the parameter, or reject this store in production mode.
- **Regression tests:**
  - After the retention period, a write succeeds.
  - Within the retention period, recreating a revoked ID is still rejected.

### L2 — Low: proxied GET/HEAD requests have no cross-site protection (code-confirmed)

- **Where:**
  - `KbffProxyRoutes.kt` L327 calls `verifyCsrfTokenSuspend`, which returns `true` for GET, HEAD and OPTIONS (`KbffSecurity.kt` L142–144).
  - There is no `Sec-Fetch-*` check here, unlike `/bff/user` (`KbffAuthRoutes.kt` L825, L957–973).
- **Attacker:** a cross-site page that the victim visits.
- **Precondition:** the session cookie uses `SameSite=Lax`, which production validation allows (`KbffRouteHelpers.kt` L233).
- **How it works:** a top-level navigation or a `GET` form to `/<proxy>/...` sends the cookie. The library then attaches the user's bearer token and calls the upstream API.
- **Impact:** any upstream GET endpoint with side effects can be triggered. The attacker cannot read the response, because only safe content types are rendered and others are sent as downloads.
- **Responsibility:** this is mainly the upstream API's responsibility, but the library could block it cheaply.
- **Fix:** add an option, on by default, that rejects proxied requests where `Sec-Fetch-Site` is `cross-site` or `Sec-Fetch-Mode` is `navigate`.
- **Tests:**
  - A cross-site navigation GET returns `403`.
  - A same-origin `fetch` GET is proxied.
  - A request with no fetch-metadata headers keeps the configured behaviour.

---

## Hypotheses and functional notes (not verified)

- **Idle timeout does not slide with activity:** `KbffSession.lastAccessedAt` changes only at login and refresh (`KbffAuthRoutes.kt` L670, `KbffProxyRoutes.kt` L698/L763). If access tokens live 30 minutes or longer, active users are logged out 30 minutes after login. This fails closed, so it is not a security bug.
- **Possible stale refresh token on stores without refresh coordination:** for storage that does not implement `KbffRefreshSessionStorage`, a concurrent host `sessions.set(...)` could write back an older refresh token after a refresh. If the identity server detects refresh-token reuse, this logs the user out. I did not reproduce this.
- **No back-channel logout:** logging out at the identity server does not end library sessions until a refresh fails or the session expires.
- **RS256 only:** ID tokens signed with other algorithms are rejected, which fails closed.

## Host or integration requirements (not library defects)

- The host must call `installKbffSecurityHeaders` itself. HSTS and the login rate limiter both depend on correctly configured `XForwardedHeaders` with `useLastProxy` or `skipKnownProxies`.
- A permissive CORS setup with `allowCredentials` would expose the CSRF token from `/bff/user`.
- The host must give `OidcService` and `kbffProxyRoutes` separate `HttpClient` engines, and TLS verification for proxy upstreams depends on the host's engine.
- Production requires a host-implemented, linearizable `KbffLoginCoordinator` and refresh-capable storage. Their correctness cannot be checked here.
- The application-wide CSRF interceptor runs only once `kbffAuthRoutes` or `installKbffCsrfProtection` is called. Host routes that read `KbffSession` outside `authenticate {}` rely on it being installed.

---

## Protections confirmed present

- **Login correlation:**
  - `state`, nonce and PKCE S256 are generated with `SecureRandom`.
  - Each login transaction is tied to `__Host-` binding and browser cookies, consumed atomically, and compared in constant time (`KbffAuthRoutes.kt` L553–615).
  - Duplicate callback parameters are rejected, and the RFC 9207 `iss` value is checked.
- **Session rotation:** a new transport ID is issued at login, the previous session is invalidated, and logout revokes the session and any linked pending logins.
- **ID-token validation:**
  - The discovery issuer must exactly equal the configured authority, and every endpoint must be on the HTTPS origin allowlist.
  - Nimbus checks iss, aud, exp and nonce, using RS256 only.
  - The library also checks extra audiences, `azp`, `nbf`, `at_hash`, a matching `sub` in UserInfo, and the same identity and `auth_time` on refresh.
  - All OIDC HTTP clients have redirects turned off and limit response size to 1 MiB.
  - The JWKS connection forces hostname verification and is rate-limited.
- **Production cookie checks:** startup validation requires `__Host-`, `Secure`, `HttpOnly`, `Path=/`, no `Domain`, `SameSite` Lax or Strict, and a bounded `maxAge` (`KbffRouteHelpers.kt` L204–242). `isProduction` defaults to true, and HTTPS URLs are required.
- **CSRF:** a custom header must equal a per-session token (constant-time compare, exactly one header). Logout without a session needs `Sec-Fetch-Site: same-origin`.
- **Proxy controls:**
  - The target is fixed by configuration, and the origin is checked again.
  - Path segments containing `%`, `\`, `;`, `.` or `..` are rejected, and the result must stay under the base path.
  - Query keys cannot override configured ones.
  - Request and response headers are allowlisted, so `Cookie` and `Set-Cookie` are never forwarded.
  - Upstream redirects are not followed, and `Location` is rewritten to the same origin.
  - Encoded responses are refused, and unsafe content types are sent as attachments with a sandbox CSP.
  - Request and response sizes, timeouts, and global, per-session and per-principal concurrency are all limited.
- **Secrets:** `toString` redacts secrets on the configuration, session and principal objects. I found no token logging.
- **Return URLs:** only same-origin relative paths are accepted. `//`, `\`, encoded `/` and `\`, dot segments, control characters, and the auth paths themselves are rejected.

## Dependencies

The resolved production set is Ktor 3.6.3, nimbus-jose-jwt 10.11.1, oauth2-oidc-sdk 11.39.1, json-smart 2.6.1, Arrow 2.4.0 and kotlinx-serialization 1.13.0. Netty and logback are test-only.

- Current advisories list fixes in Ktor 3.6.1 and 3.6.2, so 3.6.3 is not affected.
- The json-smart CVE-2026-113602 affects versions up to 2.6.0, so 2.6.1 is not affected.
- I found no advisory for the resolved Nimbus versions.
- Publishing to anywhere other than the local Maven repository fails without signing credentials.

---

## Coverage, commands and next steps

- **Commands run (scratch copy only):**
  - `./gradlew test --tests '*ReviewReproTest*' --offline`: both reproductions passed.
  - `./gradlew test --offline`: 319 tests (317 existing plus 2 reproductions), 0 failures.
  - `./gradlew --stop` to shut down the build daemons.
- **Not tested:**
  - Real identity servers or TLS engines (Netty or CIO).
  - Distributed coordinator and storage implementations.
  - Multi-instance races.
  - Ktor plugin-order interactions beyond reading the code.
  - Streaming cancellation under real network failures.
- **Next steps, in priority order:**
  1. Fix M1 (per-client capacity limits, a production requirement to set the transaction store and client-key resolver explicitly).
  2. Fix L1 (prune revocation records or forbid this store in production).
  3. Add the fetch-metadata check to the proxy (L2).
  4. Decide whether the idle timeout should slide with activity.
  5. Add integration tests against a real JSSE engine and a mocked identity server over TLS.

---

## Appendix: reproduction tests

These tests ran in a scratch copy of the repository. They are not part of the project test suite. To run them, save the code as `src/test/kotlin/com/knowledgespike/feature/kbff/presentation/route/ReviewReproTest.kt` and run `./gradlew test --tests '*ReviewReproTest*'`.

```kotlin
package com.knowledgespike.feature.kbff.presentation.route

import arrow.core.right
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.data.repository.SessionCapacityExceededException
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.service.OidcService
import io.ktor.client.request.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.server.testing.*
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class ReviewReproTest {

    private fun config() = KbffConfiguration().apply {
        environment(isProduction = false)
        oidc {
            authority = "https://idp.example.test"
            clientId = "client"
            clientSecret = "secret"
            redirectUri = "http://localhost/signin-oidc"
        }
    }

    @Test
    fun `unauthenticated clients exhaust global login capacity for everyone`() = testApplication {
        val oidc = mockk<OidcService>(relaxed = true)
        every { oidc.generateState() } answers { UUID.randomUUID().toString() + UUID.randomUUID() }
        every { oidc.generateNonce() } answers { UUID.randomUUID().toString() }
        every { oidc.generateCodeVerifier() } answers { UUID.randomUUID().toString() + UUID.randomUUID() }
        every { oidc.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidc.getAuthorizationUrl(any(), any(), any()) } returns "https://idp.example.test/authorize".right()
        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                // Simulates distinct source IPs (default resolver is request.origin.remoteHost).
                kbffAuthRoutes(
                    oidc, config(), sessionStorage = storage,
                    loginClientKeyResolver = { it.request.headers["X-Sim-Ip"] ?: "unknown" }
                )
            }
        }
        val client = createClient { followRedirects = false }
        var accepted = 0
        // 100 "IPs" x 10 requests (the per-client cap) = 1000 pending transactions; with a 5 minute TTL
        // and 10/min per client, ~20 real IPs sustain this indefinitely.
        repeat(100) { ip ->
            repeat(10) {
                val r = client.get("/bff/login") { header("X-Sim-Ip", "10.0.0.$ip") }
                if (r.status == HttpStatusCode.Found) accepted++
            }
        }
        println("REPRO accepted attacker logins=$accepted")
        val victim = client.get("/bff/login") { header("X-Sim-Ip", "192.0.2.77") }
        println("REPRO victim status=${victim.status}")
        assertEquals(HttpStatusCode.ServiceUnavailable, victim.status)
    }

    @Test
    fun `in-memory revocation tombstones ignore retention and block new sessions permanently`() = runBlocking {
        var now = 1_000_000L
        val storage = InMemoryKbffSessionStorage(
            maxSessions = 100,
            maxRevokedSessionIds = 3,
            revocationRetentionMillis = 1_000L,
            clockMillis = { now }
        )
        repeat(3) { i ->
            storage.write("s$i", "v")
            storage.invalidate("s$i")
        }
        now += 24 * 60 * 60 * 1000L // one day later, far beyond the 1s retention
        val error = assertFailsWith<SessionCapacityExceededException> { storage.write("fresh-session", "v") }
        println("REPRO tombstone write failure=${error.message}")
    }
}
```
