package com.knowledgespike.feature.kbff.presentation.route

import arrow.core.left
import arrow.core.right
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.*
import com.knowledgespike.feature.kbff.domain.repository.KbffLoginCoordinator
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSessionStorage
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.presentation.auth.installKbffCsrfProtection
import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.server.testing.*
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import org.koin.dsl.module
import org.koin.ktor.plugin.Koin
import strikt.api.expectThat
import strikt.assertions.contains
import strikt.assertions.hasSize
import strikt.assertions.isEqualTo
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.*
import kotlin.time.Duration.Companion.milliseconds

class KbffAuthRoutesTest {

    @Test
    fun `logout revokes a claimed session with csrf disabled`() = assertLogoutRevokesClaim(enableCsrf = false)

    @Test
    fun `logout revokes a claimed session with csrf enabled`() = assertLogoutRevokesClaim(enableCsrf = true)

    @Test
    fun `logout rejects a claimed session with a missing csrf token`() = assertLogoutRevokesClaim(
        enableCsrf = true,
        csrfHeader = null,
        expectedStatus = HttpStatusCode.Forbidden,
        claimRemainsCommittable = true
    )

    @Test
    fun `logout rejects a claimed session with an incorrect csrf token`() = assertLogoutRevokesClaim(
        enableCsrf = true,
        csrfHeader = "incorrect-csrf-token",
        expectedStatus = HttpStatusCode.Forbidden,
        claimRemainsCommittable = true
    )

    private fun assertLogoutRevokesClaim(
        enableCsrf: Boolean,
        csrfHeader: String? = "csrf-token",
        expectedStatus: HttpStatusCode = HttpStatusCode.OK,
        claimRemainsCommittable: Boolean = false,
        transformer: SessionTransportTransformer? = null
    ) = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "claimed-session",
            accessToken = "access-token",
            refreshToken = "refresh-token",
            csrfToken = "csrf-token"
        ).asActiveTestSession()
        val config = testAuthConfiguration().apply { security { this.enableCsrf = enableCsrf } }

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    transformer?.let(::transform)
                }
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val cookieValue = sessionCookie.substringAfter('=')
        val transportId = transformer?.transformRead(cookieValue) ?: cookieValue
        val snapshot = requireNotNull(storage.readRefreshSnapshot(transportId))
        val claim = requireNotNull(storage.claimRefresh(transportId, snapshot.generation, snapshot.refreshGeneration))

        val response = client.post("/bff/logout") {
            header(HttpHeaders.Cookie, sessionCookie)
            csrfHeader?.let { header("X-CSRF", it) }
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }

        assertEquals(expectedStatus, response.status)
        assertEquals(
            claimRemainsCommittable,
            storage.commitRefresh(transportId, claim, snapshot.value),
            "An invalid CSRF token must not revoke the active claim"
        )
    }

    @Test
    fun `logout recovers a claimed session through its configured cookie transformer`() = assertLogoutRevokesClaim(
        enableCsrf = true,
        transformer = PrefixSessionTransformer
    )

    @Test
    fun `logout rejects a storage instance different from the Ktor session provider`() {
        val oidcService = mockk<OidcService>(relaxed = true)
        val providerStorage = InMemoryKbffSessionStorage()
        val routeStorage = InMemoryKbffSessionStorage()

        assertFailsWith<IllegalStateException> {
            testApplication {
                application {
                    install(ContentNegotiation) { json() }
                    install(Sessions) { cookie<KbffSession>("KBFF_SESSION", providerStorage) }
                    routing {
                        kbffAuthRoutes(
                            oidcService,
                            testAuthConfiguration(),
                            sessionStorage = routeStorage
                        )
                    }
                }
                startApplication()
            }
        }
    }

    @Test
    fun `logout does not report success when session invalidation fails`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        val backingStorage = InMemoryKbffSessionStorage()
        val failingStorage = object : KbffSessionStorage by backingStorage {
            override suspend fun invalidate(id: String) {
                throw IllegalStateException("test storage failure")
            }
        }
        val session = KbffSession(sessionId = "failure-session", csrfToken = "csrf-token").asActiveTestSession()

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", failingStorage) }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = failingStorage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(';')
        val transportId = sessionCookie.substringAfter('=')
        val response = client.post("/bff/logout") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-CSRF", "csrf-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }

        assertEquals(HttpStatusCode.ServiceUnavailable, response.status)
        assertEquals("csrf-token", Json.decodeFromString<KbffSession>(backingStorage.read(transportId)).csrfToken)
    }

    @Test
    fun `login admission limits one client without blocking another and recovers`() {
        val now = AtomicLong(1_000)
        val admission = LoginAdmissionController(maxRequests = 2, windowMillis = 1_000, maxClients = 2, clockMillis = now::get)
        assertTrue(admission.allow("client-a"))
        assertTrue(admission.allow("client-a"))
        assertFalse(admission.allow("client-a"))
        assertTrue(admission.allow("client-b"))
        assertTrue(admission.allow("client-c"))
        now.addAndGet(1_001)
        assertTrue(admission.allow("client-a"))
        assertTrue(admission.allow("client-c"))
    }

    @Test
    fun `pending login capacity admits unrelated clients by evicting an old binding`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        repeat(1_000) { index ->
            assertTrue(coordinator.register("binding-$index", "browser-$index"))
        }

        assertTrue(coordinator.register("fresh-binding", "fresh-browser"))

        var rejectedCommits = 0
        repeat(1_000) { index ->
            if (!coordinator.commit("binding-$index", "session-$index") {}) rejectedCommits += 1
        }
        assertEquals(1, rejectedCommits)
    }

    @Test
    fun `login route invalidates the stored transaction displaced by an unrelated client`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } coAnswers {
            "https://auth.example.com/authorize?state=${firstArg<String>()}".right()
        }
        val sessionStorage = InMemoryKbffSessionStorage()
        val loginTransactionStorage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            idleTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            absoluteTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            trackRevokedSessionIds = false
        )
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", sessionStorage) }
            routing {
                kbffAuthRoutes(
                    oidcService = oidcService,
                    configuration = testAuthConfiguration(),
                    sessionStorage = sessionStorage,
                    loginTransactionStorage = loginTransactionStorage,
                    loginClientKeyResolver = { call -> call.request.headers["X-Test-Client"] ?: "unknown" },
                    maxLoginTransactions = 1,
                    maxLoginTransactionsPerClient = 1
                )
            }
        }

        val testClient = createClient { followRedirects = false }
        val displacedLogin = testClient.get("/bff/login") { header("X-Test-Client", "192.0.2.1") }
        val displacedState = requireNotNull(displacedLogin.headers[HttpHeaders.Location]).substringAfter("state=")
        val displacedCookies = displacedLogin.headers.getAll(HttpHeaders.SetCookie).orEmpty()
            .joinToString("; ") { it.substringBefore(';') }
        val replacementLogin = testClient.get("/bff/login") { header("X-Test-Client", "192.0.2.2") }
        val replacementState = requireNotNull(replacementLogin.headers[HttpHeaders.Location]).substringAfter("state=")

        assertEquals(HttpStatusCode.Found, displacedLogin.status)
        assertEquals(HttpStatusCode.Found, replacementLogin.status)
        assertFalse(loginTransactionStorage.readSession("kbff-login-transaction-$displacedState").isRight())
        assertTrue(loginTransactionStorage.readSession("kbff-login-transaction-$replacementState").isRight())
        val staleCallback = testClient.get("/signin-oidc?code=unused&state=$displacedState") {
            header(HttpHeaders.Cookie, displacedCookies)
        }
        assertEquals(HttpStatusCode.BadRequest, staleCallback.status)
        coVerify(exactly = 0) { oidcService.exchangeCodeForTokens(any(), any(), any()) }
    }

    @Test
    fun `IPv6 login client keys share a slash 64 bucket`() {
        assertEquals(
            normalizeLoginClientKey("2001:db8:1:2:abcd:ef12:3456:789a"),
            normalizeLoginClientKey("2001:db8:1:2:ffff:ffff:ffff:ffff")
        )
        assertEquals("192.0.2.1", normalizeLoginClientKey("192.0.2.1"))
    }

    @Test
    fun `login rate limit rejects excess starts before provider allocation`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()
        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing { kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage) }
        }
        val client = createClient { followRedirects = false }
        repeat(10) { assertEquals(HttpStatusCode.Found, client.get("/bff/login").status) }
        val limited = client.get("/bff/login")
        assertEquals(HttpStatusCode.TooManyRequests, limited.status)
        assertEquals("60", limited.headers[HttpHeaders.RetryAfter])
        coVerify(exactly = 10) { oidcService.getAuthorizationUrl(any(), any(), any()) }
    }

    @Test
    fun `auth route installation protects host mutations without an extra csrf installation`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "csrf-session", accessToken = "access", csrfToken = "csrf",
            expiresAt = now + 60_000, createdAt = now, lastAccessedAt = now
        )
        val storage = InMemoryKbffSessionStorage()
        var mutations = 0
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                post("/host-mutation") {
                    mutations += 1
                    call.respond("changed")
                }
                kbffAuthRoutes(mockk<OidcService>(), testAuthConfiguration(), sessionStorage = storage)
            }
        }
        val cookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(';')
        val missing = client.post("/host-mutation") { header(HttpHeaders.Cookie, cookie) }
        assertEquals(HttpStatusCode.Forbidden, missing.status)
        val valid = client.post("/host-mutation") {
            header(HttpHeaders.Cookie, cookie)
            header("X-CSRF", "csrf")
        }
        assertEquals(HttpStatusCode.OK, valid.status)
        assertEquals(1, mutations)
    }

    @Test
    fun `csrf guard installation is idempotent and rejects conflicting settings`() = testApplication {
        val config = testAuthConfiguration()
        val conflicting = testAuthConfiguration().apply { security { csrfHeaderName = "X-Other-CSRF" } }
        application {
            installKbffCsrfProtection(config)
            installKbffCsrfProtection(config)
            assertFailsWith<IllegalArgumentException> { installKbffCsrfProtection(conflicting) }
            routing { get("/health") { call.respond("ok") } }
        }
        assertEquals(HttpStatusCode.OK, client.get("/health").status)
    }

    @Test
    fun `logout revocation blocks a pending callback commit`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        assertTrue(coordinator.register("binding-one"))

        assertEquals(emptySet(), coordinator.revoke("binding-one"))
        var committed = false
        val accepted = coordinator.commit("binding-one", "transport-session") {
            committed = true
        }

        assertFalse(accepted)
        assertFalse(committed)
    }

    @Test
    fun `logout can invalidate a callback session that committed first`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        assertTrue(coordinator.register("binding-two", "browser-two"))
        var committed = false

        val accepted = coordinator.commit("binding-two", "transport-session") {
            committed = true
        }

        assertTrue(accepted)
        assertTrue(committed)
        assertEquals(setOf("transport-session"), coordinator.revokeBrowser("browser-two"))
    }

    @Test
    fun `callback commit releases one-time binding but retains browser session tracking`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        assertTrue(coordinator.register("binding", "browser"))
        assertTrue(coordinator.commit("binding", "transport-session") {})

        assertTrue(coordinator.register("binding", "browser"))
        assertEquals(setOf("transport-session"), coordinator.revokeBrowser("browser"))
    }

    @Test
    fun `logout revokes every login binding and committed session for the browser`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        assertTrue(coordinator.register("binding-old", "browser-generation"))
        assertTrue(coordinator.register("binding-new", "browser-generation"))
        assertTrue(coordinator.commit("binding-old", "old-session") {})
        assertTrue(coordinator.commit("binding-new", "new-session") {})

        assertEquals(
            setOf("old-session", "new-session"),
            coordinator.revokeBrowser("browser-generation")
        )
        assertFalse(coordinator.commit("binding-old", "late-old-session") {})
        assertFalse(coordinator.commit("binding-new", "late-new-session") {})
    }

    @Test
    fun `committed browser session remains revocable beyond the former short retention`() = runBlocking {
        val now = AtomicLong(1_000)
        val coordinator = LoginBindingCoordinator(now::get)
        assertTrue(coordinator.register("binding", "browser"))
        assertTrue(coordinator.commit("binding", "transport-session") {})

        now.addAndGet(31_000)

        assertEquals(setOf("transport-session"), coordinator.revokeBrowser("browser"))
    }

    @Test
    fun `login binding expiry uses the injected clock`() {
        val now = AtomicLong(1_000)
        val coordinator = LoginBindingCoordinator(now::get)
        assertTrue(coordinator.register("binding"))

        now.addAndGet(LOGIN_TRANSACTION_TTL_MILLIS - 1)
        assertFalse(coordinator.register("binding"))

        now.addAndGet(2)
        assertTrue(coordinator.register("binding"))
    }

    @Test
    fun `expired bindings release capacity while browser generation remains active`() {
        val now = AtomicLong(1_000)
        val coordinator = LoginBindingCoordinator(now::get)
        assertTrue(coordinator.register("first", "browser"))
        now.addAndGet(LOGIN_TRANSACTION_TTL_MILLIS - 1)
        assertTrue(coordinator.register("second", "browser"))

        now.addAndGet(2)

        assertTrue(coordinator.register("third", "browser"))
        assertTrue(coordinator.isTrackedActive("browser"))
        assertEquals(2, coordinator.trackedCounts().first)
    }

    @Test
    fun `pending bindings are capped per browser generation`() {
        val coordinator = LoginBindingCoordinator(maxPendingBindingsPerBrowser = 2)

        assertTrue(coordinator.register("first", "browser"))
        assertTrue(coordinator.register("second", "browser"))
        assertFalse(coordinator.register("third", "browser"))
        assertTrue(coordinator.register("other", "other-browser"))
    }

    @Test
    fun `anonymous browser revocation does not retain expired binding capacity`() = runBlocking {
        val now = AtomicLong(1_000)
        val coordinator = LoginBindingCoordinator(
            clockMillis = now::get,
            maxBrowserGenerations = 2,
            maxPendingBindingsPerBrowser = 2
        )
        assertTrue(coordinator.register("first", "anonymous-browser"))
        assertTrue(coordinator.register("second", "anonymous-browser"))
        assertEquals(emptySet(), coordinator.revokeBrowser("anonymous-browser"))

        now.addAndGet(LOGIN_TRANSACTION_TTL_MILLIS + 1)

        assertTrue(coordinator.register("unrelated", "unrelated-browser"))
        assertEquals(1, coordinator.trackedCounts().first)
    }

    @Test
    fun `revoked pending binding expires and releases capacity`() = runBlocking {
        val now = AtomicLong(1_000)
        val coordinator = LoginBindingCoordinator(now::get)
        assertTrue(coordinator.register("binding"))
        assertEquals(emptySet(), coordinator.revoke("binding"))
        now.addAndGet(KbffSession.ABSOLUTE_TIMEOUT_MILLIS + LOGIN_TRANSACTION_TTL_MILLIS + 1)
        assertTrue(coordinator.register("binding"))
    }

    @Test
    fun `parent revocation rejects late registrations and revokes committed sessions`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        assertTrue(coordinator.register("binding", "browser", "parent"))
        assertTrue(coordinator.commit("binding", "new-session") {})
        assertEquals(setOf("new-session"), coordinator.revokeParent("parent"))
        assertFalse(coordinator.register("late-binding", "late-browser", "parent"))
    }

    @Test
    fun `parent revocation before login registration blocks delayed registration`() = runBlocking {
        val coordinator = LoginBindingCoordinator()

        assertEquals(emptySet(), coordinator.revokeParent("parent"))

        assertFalse(coordinator.register("late-binding", "browser", "parent"))
        assertTrue(coordinator.register("unrelated-binding", "other-browser", "other-parent"))
    }

    @Test
    fun `production requires shared login coordination`() {
        val configuration = testAuthConfiguration().apply { environment(isProduction = true) }.snapshot()

        val failure = assertFailsWith<IllegalStateException> {
            validateLoginCoordinator(configuration, LoginBindingCoordinator())
        }

        assertContains(failure.message.orEmpty(), "shared, linearizable login coordinator")
    }

    @Test
    fun `revokeBrowser ignores unknown browser ids without exhausting capacity`() = runBlocking {
        val coordinator = LoginBindingCoordinator(maxBrowserGenerations = 5)
        repeat(100) { idx ->
            assertEquals(emptySet(), coordinator.revokeBrowser("unknown-browser-$idx"))
        }
        assertTrue(coordinator.register("valid-binding", "valid-browser"))
    }

    @Test
    fun `revoke by bindingId returns all committed sessions in the browser entry`() = runBlocking {
        val coordinator = LoginBindingCoordinator()
        assertTrue(coordinator.register("binding-1", "shared-browser"))
        assertTrue(coordinator.commit("binding-1", "session-1") {})
        assertTrue(coordinator.register("binding-2", "shared-browser"))
        assertTrue(coordinator.commit("binding-2", "session-2") {})
        assertTrue(coordinator.register("binding-3", "shared-browser"))

        val revoked = coordinator.revoke("binding-3")
        assertEquals(setOf("session-1", "session-2"), revoked)
    }

    @Test
    fun `login admission isolates clients when custom client key resolver uses forwarded address`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()
        val storage = InMemoryKbffSessionStorage()
        val config = testAuthConfiguration()

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                kbffAuthRoutes(
                    oidcService = oidcService,
                    configuration = config,
                    sessionStorage = storage,
                    loginClientKeyResolver = { call ->
                        call.request.headers["X-Forwarded-For"]?.substringBefore(",")?.trim()
                            ?: call.request.local.remoteHost
                    }
                )
            }
        }

        val noRedirectClient = createClient { followRedirects = false }
        repeat(10) {
            val res = noRedirectClient.get("/bff/login") { header("X-Forwarded-For", "203.0.113.10") }
            assertEquals(HttpStatusCode.Found, res.status)
        }
        val throttled = noRedirectClient.get("/bff/login") { header("X-Forwarded-For", "203.0.113.10") }
        assertEquals(HttpStatusCode.TooManyRequests, throttled.status)

        val otherClient = noRedirectClient.get("/bff/login") { header("X-Forwarded-For", "203.0.113.20") }
        assertEquals(HttpStatusCode.Found, otherClient.status)
    }

    @Test
    fun `re-login callback revokes an active claimed refresh session`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val priorTransportId = "prior-claimed-session"
        val priorSession = KbffSession(
            sessionId = "prior-session-id",
            accessToken = "old-token",
            refreshToken = "old-refresh",
            csrfToken = "old-csrf",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        val serializer = object : SessionSerializer<KbffSession> {
            override fun deserialize(text: String) = Json.decodeFromString(KbffSession.serializer(), text)
            override fun serialize(session: KbffSession) = Json.encodeToString(KbffSession.serializer(), session)
        }
        storage.write(priorTransportId, serializer.serialize(priorSession))
        val snap = requireNotNull(storage.readRefreshSnapshot(priorTransportId))
        val claim = requireNotNull(storage.claimRefresh(priorTransportId, snap.generation, snap.refreshGeneration))

        val oidcService = mockk<OidcService>(relaxed = true)
        val stateHolder = java.util.concurrent.atomic.AtomicReference<String>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
            stateHolder.set(firstArg())
            "https://auth.example.com/authorize".right()
        }
        coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
        coEvery { oidcService.exchangeCodeForTokens("relogin-code", any(), any()) } returns KbffSession(
            sessionId = "new-session",
            accessToken = "new-access",
            expiresAt = System.currentTimeMillis() + 60_000,
            claims = listOf(KbffClaim("sub", "user-1"))
        ).right()
        coEvery { oidcService.getUserInfoClaims(any(), any()) } returns emptyList<KbffClaim>().right()

        val config = testAuthConfiguration()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    this.serializer = serializer
                }
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val noRedirectClient = createClient { followRedirects = false }
        val loginRes = noRedirectClient.get("/bff/login") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$priorTransportId")
        }
        assertEquals(HttpStatusCode.Found, loginRes.status)
        val loginCookies = loginRes.headers.getAll(HttpHeaders.SetCookie).orEmpty()
            .map { it.substringBefore(";") }
            .filterNot { it.startsWith("KBFF_SESSION=") }
            .joinToString("; ")

        val callbackRes = noRedirectClient.get("/signin-oidc?code=relogin-code&state=${stateHolder.get()}") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$priorTransportId; $loginCookies")
        }
        assertEquals(HttpStatusCode.Found, callbackRes.status)
        // Prior claimed session must be revoked so its in-flight refresh cannot commit
        assertFalse(storage.commitRefresh(priorTransportId, claim, serializer.serialize(priorSession)))
    }

    @Test
    fun `logout after a second login blocks an older callback still exchanging tokens`() = testApplication {
        val oidcService = mockk<OidcService>()
        val states = java.util.concurrent.CopyOnWriteArrayList<String>()
        val exchangeStarted = CompletableDeferred<Unit>()
        val releaseExchange = CompletableDeferred<Unit>()
        val expiry = System.currentTimeMillis() + 60_000
        val tokenSession = KbffSession(
            sessionId = "provider-session",
            accessToken = "access-token",
            expiresAt = expiry,
            claims = listOf(KbffClaim("sub", "user-123"))
        )
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
            states += firstArg<String>()
            "https://auth.example.com/authorize".right()
        }
        coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
        coEvery { oidcService.exchangeCodeForTokens("code-a", any(), any()) } coAnswers {
            exchangeStarted.complete(Unit)
            releaseExchange.await()
            tokenSession.right()
        }
        coEvery { oidcService.exchangeCodeForTokens("code-b", any(), any()) } returns tokenSession.right()
        coEvery { oidcService.getUserInfoClaims(any(), any()) } returns emptyList<KbffClaim>().right()
        coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
        every { oidcService.close() } returns Unit
        val storage = InMemoryKbffSessionStorage()

        application {
            install(ContentNegotiation) { json() }
            val config = testAuthConfiguration()
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        coroutineScope {
            val loginA = client.get("/bff/login")
            val cookiesA = cookieHeader(loginA)
            val loginB = client.get("/bff/login") {
                header(HttpHeaders.Cookie, cookiesA)
            }
            val cookiesB = cookieHeader(loginB)
            val callbackA = async {
                client.get("/signin-oidc?code=code-a&state=${states[0]}") {
                    header(HttpHeaders.Cookie, cookiesA)
                }
            }
            exchangeStarted.await()

            val callbackB = client.get("/signin-oidc?code=code-b&state=${states[1]}") {
                header(HttpHeaders.Cookie, cookiesB)
            }
            assertEquals(HttpStatusCode.Found, callbackB.status)
            val sessionCookie = callbackB.headers.getAll(HttpHeaders.SetCookie).orEmpty()
                .first { it.startsWith("KBFF_SESSION=") }
                .substringBefore(";")
            val userResponse = client.get("/bff/user") {
                header(HttpHeaders.Cookie, sessionCookie)
            }
            val csrfToken = Json.parseToJsonElement(userResponse.bodyAsText())
                .jsonObject["csrfToken"]!!.jsonPrimitive.content
            val logout = client.post("/bff/logout") {
                header(HttpHeaders.Cookie, "$sessionCookie; $cookiesB")
                header("X-CSRF", csrfToken)
            }
            assertEquals(HttpStatusCode.Found, logout.status)

            releaseExchange.complete(Unit)
            val delayedCallback = callbackA.await()
            assertEquals(HttpStatusCode.BadRequest, delayedCallback.status)
            assertEquals(
                null,
                delayedCallback.headers.getAll(HttpHeaders.SetCookie)?.firstOrNull { it.startsWith("KBFF_SESSION=") }
            )
            val userAfterLogout = client.get("/bff/user") {
                header(HttpHeaders.Cookie, sessionCookie)
            }
            assertEquals(HttpStatusCode.Unauthorized, userAfterLogout.status)
        }
    }

    @Test
    fun `logout on another route installation blocks an in flight callback with shared coordination`() =
        testApplication {
            val oidcService = mockk<OidcService>()
            val coordinator = LoginBindingCoordinator()
            val storage = InMemoryKbffSessionStorage()
            val loginStorage = InMemoryKbffSessionStorage()
            val state = java.util.concurrent.atomic.AtomicReference<String>()
            val exchangeStarted = CompletableDeferred<Unit>()
            val releaseExchange = CompletableDeferred<Unit>()
            val tokenSession = KbffSession(
                sessionId = "pending-provider-session",
                accessToken = "pending-access-token",
                expiresAt = System.currentTimeMillis() + 60_000
            )
            every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
            every { oidcService.generateNonce() } returns "nonce"
            every { oidcService.generateCodeVerifier() } returns "verifier"
            every { oidcService.generateCodeChallenge(any()) } returns "challenge"
            coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
                state.set(firstArg())
                "https://auth.example.com/authorize".right()
            }
            coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
            coEvery { oidcService.exchangeCodeForTokens(any(), any(), any()) } coAnswers {
                exchangeStarted.complete(Unit)
                releaseExchange.await()
                tokenSession.right()
            }
            coEvery { oidcService.getUserInfoClaims(any(), any()) } returns emptyList<KbffClaim>().right()
            coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
            every { oidcService.close() } returns Unit
            val configuration = testAuthConfiguration().apply {
                security { enableCsrf = false }
            }
            application {
                install(ContentNegotiation) { json() }
                install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
                routing {
                    kbffAuthRoutes(
                        oidcService,
                        configuration,
                        loginPath = "/instance-a/login",
                        callbackPath = "/instance-a/callback",
                        logoutPath = "/instance-a/logout",
                        sessionStorage = storage,
                        loginTransactionStorage = loginStorage,
                        loginCoordinator = coordinator
                    )
                    kbffAuthRoutes(
                        oidcService,
                        configuration,
                        loginPath = "/instance-b/login",
                        callbackPath = "/instance-b/callback",
                        logoutPath = "/instance-b/logout",
                        sessionStorage = storage,
                        loginTransactionStorage = loginStorage,
                        loginCoordinator = coordinator
                    )
                }
            }

            val client = createClient { followRedirects = false }
            val loginResponse = client.get("/instance-a/login")
            val loginCookies = cookieHeader(loginResponse)
            coroutineScope {
                val callback = async {
                    client.get("/instance-a/callback?code=code&state=${state.get()}") {
                        header(HttpHeaders.Cookie, loginCookies)
                    }
                }
                exchangeStarted.await()
                val logout = client.post("/instance-b/logout") {
                    header(HttpHeaders.Cookie, loginCookies)
                }
                assertEquals(HttpStatusCode.Found, logout.status)

                releaseExchange.complete(Unit)
                val rejectedCallback = callback.await()
                assertEquals(HttpStatusCode.BadRequest, rejectedCallback.status)
                assertEquals(
                    null,
                    rejectedCallback.headers.getAll(HttpHeaders.SetCookie)
                        ?.firstOrNull { it.startsWith("KBFF_SESSION=") }
                )
            }
        }

    @Test
    fun `logout revokes a pending first browser generation before its cookie arrives`() = testApplication {
        val now = System.currentTimeMillis()
        val existing = KbffSession(
            sessionId = "existing", accessToken = "existing-access", csrfToken = "existing-csrf",
            expiresAt = now + 60_000, createdAt = now, lastAccessedAt = now
        )
        val exchangeStarted = CompletableDeferred<Unit>()
        val releaseExchange = CompletableDeferred<Unit>()
        val state = java.util.concurrent.atomic.AtomicReference<String>()
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
            state.set(firstArg())
            "https://auth.example.com/authorize".right()
        }
        coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
        coEvery { oidcService.exchangeCodeForTokens(any(), any(), any()) } coAnswers {
            exchangeStarted.complete(Unit)
            releaseExchange.await()
            KbffSession(
                sessionId = "new", accessToken = "new-access", expiresAt = System.currentTimeMillis() + 60_000,
                claims = listOf(KbffClaim("sub", "user-123"))
            ).right()
        }
        coEvery { oidcService.getUserInfoClaims(any(), any()) } returns emptyList<KbffClaim>().right()
        coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
        every { oidcService.close() } returns Unit
        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed-session") {
                    call.sessions.set(existing)
                    call.respond("ok")
                }
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }
        val client = createClient { followRedirects = false }
        val originalCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(';')
        val login = client.get("/bff/login") { header(HttpHeaders.Cookie, originalCookie) }
        assertEquals(HttpStatusCode.Found, login.status)
        val newCookies = cookieHeader(login)
        coroutineScope {
            val callback = async {
                client.get("/signin-oidc?code=code-a&state=${state.get()}") {
                    header(HttpHeaders.Cookie, "$originalCookie; $newCookies")
                }
            }
            exchangeStarted.await()
            val logout = client.post("/bff/logout") {
                header(HttpHeaders.Cookie, originalCookie)
                header("X-CSRF", "existing-csrf")
            }
            assertEquals(HttpStatusCode.Found, logout.status)
            releaseExchange.complete(Unit)
            assertEquals(HttpStatusCode.BadRequest, callback.await().status)
        }
    }

    @Test
    fun `logout invalidates callback cookie delivered after previous retention window`() = testApplication {
        val now = System.currentTimeMillis()
        val existing = KbffSession(
            sessionId = "existing", accessToken = "existing-access", csrfToken = "existing-csrf",
            expiresAt = now + 120_000, createdAt = now, lastAccessedAt = now
        )
        val logoutReadSession = CompletableDeferred<Unit>()
        val releaseLogout = CompletableDeferred<Unit>()
        val state = java.util.concurrent.atomic.AtomicReference<String>()
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
            state.set(firstArg())
            "https://auth.example.com/authorize".right()
        }
        coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
        coEvery { oidcService.exchangeCodeForTokens(any(), any(), any()) } returns KbffSession(
            sessionId = "new", accessToken = "new-access", expiresAt = now + 120_000,
            claims = listOf(KbffClaim("sub", "user-123"))
        ).right()
        coEvery { oidcService.getUserInfoClaims(any(), any()) } returns emptyList<KbffClaim>().right()
        coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
        every { oidcService.close() } returns Unit
        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            intercept(ApplicationCallPipeline.Plugins) {
                if (call.request.path() == "/bff/logout") {
                    assertEquals(existing, call.sessions.get<KbffSession>())
                    logoutReadSession.complete(Unit)
                    releaseLogout.await()
                }
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(existing)
                    call.respond("ok")
                }
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }
        val client = createClient { followRedirects = false }
        val oldCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(';')
        val login = client.get("/bff/login") { header(HttpHeaders.Cookie, oldCookie) }
        val loginCookies = cookieHeader(login)
        coroutineScope {
            val logout = async {
                client.post("/bff/logout") {
                    header(HttpHeaders.Cookie, "$oldCookie; $loginCookies")
                    header("X-CSRF", "existing-csrf")
                }
            }
            logoutReadSession.await()
            val callback = client.get("/signin-oidc?code=code-a&state=${state.get()}") {
                header(HttpHeaders.Cookie, "$oldCookie; $loginCookies")
            }
            assertEquals(HttpStatusCode.Found, callback.status)
            val delayedCookie = callback.headers.getAll(HttpHeaders.SetCookie).orEmpty()
                .first { it.startsWith("KBFF_SESSION=") }.substringBefore(';')
            delay(31_000.milliseconds)
            releaseLogout.complete(Unit)
            assertEquals(HttpStatusCode.Found, logout.await().status)
            val afterLogout = client.get("/bff/user") { header(HttpHeaders.Cookie, delayedCookie) }
            assertEquals(HttpStatusCode.Unauthorized, afterLogout.status)
        }
    }

    @Test
    fun `callback binding remains revocable while its commit is active`() = runBlocking {
        val now = AtomicLong(1_000)
        val coordinator = LoginBindingCoordinator(now::get)
        assertTrue(coordinator.register("binding-active", "browser-active"))
        val commitStarted = CompletableDeferred<Unit>()
        val completeCommit = CompletableDeferred<Unit>()
        val commit = async {
            coordinator.commit("binding-active", "transport-session") {
                commitStarted.complete(Unit)
                completeCommit.await()
            }
        }
        commitStarted.await()
        now.addAndGet(31_000)

        val revocation = async { coordinator.revokeBrowser("browser-active") }
        completeCommit.complete(Unit)

        assertTrue(commit.await())
        assertEquals(setOf("transport-session"), revocation.await())
    }

    @Test
    fun `normalizeReturnUrl keeps safe relative path`() {
        val result = normalizeReturnUrl(
            returnUrl = "/dashboard?tab=claims#section1",
            callbackPath = "/signin-oidc"
        )

        expectThat(result).isEqualTo("/dashboard?tab=claims")
    }

    @Test
    fun `normalizeReturnUrl rejects absolute external url`() {
        val result = normalizeReturnUrl(
            returnUrl = "https://evil.example/phish",
            callbackPath = "/signin-oidc"
        )

        expectThat(result).isEqualTo("/")
    }

    @Test
    fun `normalizeReturnUrl rejects callback path`() {
        val result = normalizeReturnUrl(
            returnUrl = "/signin-oidc",
            callbackPath = "/signin-oidc"
        )

        expectThat(result).isEqualTo("/")
    }

    @Test
    fun `normalizeReturnUrl rejects protocol relative url`() {
        val result = normalizeReturnUrl(
            returnUrl = "//evil.example/path",
            callbackPath = "/signin-oidc"
        )

        expectThat(result).isEqualTo("/")
    }

    @Test
    fun `normalizeReturnUrl rejects encoded slashes and backslashes`() {
        val payloads = listOf(
            "/%2Fevil.com",
            "/%2f/evil.com",
            "/%2F@evil.com",
            "/%5Cevil.com",
            "/%5cevil.com",
            "/\\evil.com",
            "/app\r\nSet-Cookie: a=b"
        )
        payloads.forEach { payload ->
            expectThat(normalizeReturnUrl(payload, "/signin-oidc")).isEqualTo("/")
            assertTrue(isUnsafeReturnUrl(payload, "/signin-oidc"), "Expected unsafe: $payload")
        }
    }

    @Test
    fun `normalizeReturnUrl preserves raw query encoding`() {
        val result = normalizeReturnUrl(
            returnUrl = "/app?next=a%26admin=true&redirect=%2Fhome",
            callbackPath = "/signin-oidc"
        )

        expectThat(result).isEqualTo("/app?next=a%26admin=true&redirect=%2Fhome")
    }

    @Test
    fun `normalizeReturnUrl rejects callback variants and auth paths`() {
        val disallowed = listOf("/bff/login", "/bff/logout")
        val variants = listOf(
            "/signin-oidc/",
            "/foo/../signin-oidc",
            "/signin-oidc;x=1",
            "/bff/login",
            "/bff/login/",
            "/bff/logout",
            "/a/../bff/logout;foo=bar"
        )
        variants.forEach { variant ->
            expectThat(normalizeReturnUrl(variant, "/signin-oidc", disallowed)).isEqualTo("/")
        }
    }

    @Test
    fun `test login redirect`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } returns "state123"
        every { oidcService.generateNonce() } returns "nonce456"
        every { oidcService.generateCodeVerifier() } returns "verifier789"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge012"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.com/login".right()
        val storage = InMemoryKbffSessionStorage()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val response = createClient { followRedirects = false }.get("/bff/login?returnUrl=/dashboard")
        
        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("https://auth.com/login")
        
        val loginBindingCookie = response.headers.getAll(HttpHeaders.SetCookie).orEmpty().joinToString("; ")
        expectThat(loginBindingCookie).contains("KBFF_LOGIN_BINDING")
        expectThat(loginBindingCookie).contains("KBFF_BROWSER_GENERATION")
        assertFalse(loginBindingCookie.contains("KBFF_SESSION"))
    }

    @Test
    fun `all auth endpoints emit Cache-Control no-store on success and error responses`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()
        val storage = InMemoryKbffSessionStorage()
        val config = testAuthConfiguration()

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing { kbffAuthRoutes(oidcService, config, sessionStorage = storage) }
        }

        val noRedirectClient = createClient { followRedirects = false }
        val loginRes = noRedirectClient.get("/bff/login")
        assertEquals(HttpStatusCode.Found, loginRes.status)
        assertEquals("no-store", loginRes.headers[HttpHeaders.CacheControl])
        assertEquals("no-cache", loginRes.headers[HttpHeaders.Pragma])

        val callbackErrorRes = noRedirectClient.get("/signin-oidc")
        assertEquals(HttpStatusCode.BadRequest, callbackErrorRes.status)
        assertEquals("no-store", callbackErrorRes.headers[HttpHeaders.CacheControl])

        val userUnauthorizedRes = noRedirectClient.get("/bff/user")
        assertEquals(HttpStatusCode.Unauthorized, userUnauthorizedRes.status)
        assertEquals("no-store", userUnauthorizedRes.headers[HttpHeaders.CacheControl])

        val logoutForbiddenRes = noRedirectClient.post("/bff/logout")
        assertEquals(HttpStatusCode.Forbidden, logoutForbiddenRes.status)
        assertEquals("no-store", logoutForbiddenRes.headers[HttpHeaders.CacheControl])
    }

    @Test
    fun `callback rejects mismatched iss before exchanging authorization code`() = testApplication {
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService)
        coEvery { oidcService.validateCallbackIssuer("https://evil.example.com") } returns
            ValidationError("Issuer mismatch").left()
        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing { kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage) }
        }

        val noRedirectClient = createClient { followRedirects = false }
        val loginCookie = noRedirectClient.startLogin()
        val response = noRedirectClient.get("/signin-oidc?code=code123&state=state123&iss=https://evil.example.com") {
            header(HttpHeaders.Cookie, loginCookie)
        }
        assertEquals(HttpStatusCode.BadRequest, response.status)
        coVerify(exactly = 0) { oidcService.exchangeCodeForTokens(any(), any(), any()) }
    }

    @Test
    fun `error callback consumes login transaction and clears binding cookie`() = testApplication {
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService)
        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing { kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage) }
        }

        val noRedirectClient = createClient { followRedirects = false }
        val loginCookie = noRedirectClient.startLogin()
        val errorResponse = noRedirectClient.get("/signin-oidc?error=access_denied&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }
        assertEquals(HttpStatusCode.BadRequest, errorResponse.status)
        val cleared = errorResponse.headers.getAll(HttpHeaders.SetCookie).orEmpty()
            .firstOrNull { it.startsWith("KBFF_LOGIN_BINDING=") }
        assertTrue(cleared != null && cleared.contains("Max-Age=0"))

        // Attempting to replay the consumed state must fail before token exchange
        val replayResponse = noRedirectClient.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }
        assertEquals(HttpStatusCode.BadRequest, replayResponse.status)
        coVerify(exactly = 0) { oidcService.exchangeCodeForTokens(any(), any(), any()) }
    }

    @Test
    fun `expired session logout clears stale cookies for same-origin requests while rejecting cross-site requests`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
        val storage = InMemoryKbffSessionStorage()
        val config = testAuthConfiguration().apply { security { enableCsrf = true } }
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing { kbffAuthRoutes(oidcService, config, sessionStorage = storage) }
        }

        val noRedirectClient = createClient { followRedirects = false }
        // Cross-site forged logout without same-origin signal is rejected with 403
        val crossSite = noRedirectClient.post("/bff/logout") {
            header("Sec-Fetch-Site", "cross-site")
            header("X-CSRF", "stale-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        assertEquals(HttpStatusCode.Forbidden, crossSite.status)

        // Same-origin SPA logout after session expiry succeeds and clears stale cookies
        val sameOrigin = noRedirectClient.post("/bff/logout") {
            header("Sec-Fetch-Site", "same-origin")
            header("X-CSRF", "stale-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        assertEquals(HttpStatusCode.OK, sameOrigin.status)
        val setCookies = sameOrigin.headers.getAll(HttpHeaders.SetCookie).orEmpty()
        assertTrue(setCookies.any { it.startsWith("KBFF_LOGIN_BINDING=") && it.contains("Max-Age=0") })
        assertTrue(setCookies.any { it.startsWith("KBFF_BROWSER_GENERATION=") && it.contains("Max-Age=0") })
    }

    @Test
    fun `route registration fails fast when sessionStorage does not match Ktor Sessions storage`() {
        val storageA = InMemoryKbffSessionStorage()
        val storageB = InMemoryKbffSessionStorage()
        val failure = assertFailsWith<IllegalStateException> {
            testApplication {
                application {
                    install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storageA) }
                    routing {
                        kbffAuthRoutes(mockk(relaxed = true), testAuthConfiguration(), sessionStorage = storageB)
                    }
                }
                startApplication()
            }
        }
        assertTrue(failure.message.orEmpty().contains("exact same instance"))
    }

    @Test
    fun `production mode fails fast when session cookie misses required security attributes`() {
        fun validProdConfig() = KbffConfiguration().apply {
            environment(isProduction = true)
            oidc {
                authority = "https://idp.example.com"
                clientId = "client-id"
                clientSecret = "client-secret"
                redirectUri = "https://app.example.com/signin-oidc"
            }
        }

        val cases: List<Pair<String, SessionsConfig.(InMemoryKbffSessionStorage) -> Unit>> = listOf(
            "missing __Host- prefix" to { s ->
                cookie<KbffSession>("KBFF_SESSION", s) {
                    cookie.httpOnly = true; cookie.secure = true; cookie.path = "/"; cookie.extensions["SameSite"] = "Lax"
                }
            },
            "missing httpOnly" to { s ->
                cookie<KbffSession>("__Host-KBFF_SESSION", s) {
                    cookie.httpOnly = false; cookie.secure = true; cookie.path = "/"; cookie.extensions["SameSite"] = "Lax"
                }
            },
            "missing secure" to { s ->
                cookie<KbffSession>("__Host-KBFF_SESSION", s) {
                    cookie.httpOnly = true; cookie.secure = false; cookie.path = "/"; cookie.extensions["SameSite"] = "Lax"
                }
            },
            "invalid path" to { s ->
                cookie<KbffSession>("__Host-KBFF_SESSION", s) {
                    cookie.httpOnly = true; cookie.secure = true; cookie.path = "/app"; cookie.extensions["SameSite"] = "Lax"
                }
            },
            "domain set" to { s ->
                cookie<KbffSession>("__Host-KBFF_SESSION", s) {
                    cookie.httpOnly = true; cookie.secure = true; cookie.path = "/"; cookie.domain = "example.com"; cookie.extensions["SameSite"] = "Lax"
                }
            },
            "missing SameSite" to { s ->
                cookie<KbffSession>("__Host-KBFF_SESSION", s) {
                    cookie.httpOnly = true; cookie.secure = true; cookie.path = "/"
                }
            }
        )

        cases.forEach { [label, configureSessions] ->
            val storage = InMemoryKbffSessionStorage()
            assertFailsWith<IllegalStateException>("Expected startup failure for $label") {
                testApplication {
                    application {
                        install(Sessions) { configureSessions(storage) }
                        routing {
                            kbffAuthRoutes(
                                mockk(relaxed = true), validProdConfig(), sessionStorage = storage,
                                loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                                loginClientKeyResolver = { "test-client" },
                                loginCoordinator = testCoordinatorWithDistributedSupport()
                            )
                        }
                    }
                    startApplication()
                }
            }
        }

        // Valid production cookie configuration starts cleanly
        val validStorage = InMemoryKbffSessionStorage()
        testApplication {
            application {
                install(Sessions) {
                    cookie<KbffSession>("__Host-KBFF_SESSION", validStorage) {
                        cookie.httpOnly = true
                        cookie.secure = true
                        cookie.path = "/"
                        cookie.maxAgeInSeconds = 0
                        cookie.extensions["SameSite"] = "Lax"
                    }
                }
                routing {
                    kbffAuthRoutes(
                        mockk(relaxed = true), validProdConfig(), sessionStorage = validStorage,
                        loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                        loginClientKeyResolver = { "test-client" },
                        loginCoordinator = testCoordinatorWithDistributedSupport()
                    )
                }
            }
            startApplication()
        }
    }

    @Test
    fun `anonymous login expires old server session before capacity is reused`() = testApplication {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            idleTimeoutMillis = 10,
            absoluteTimeoutMillis = 100,
            clockMillis = now::get
        )
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } returnsMany listOf(
            "anonymous-login-state-one",
            "anonymous-csrf-one",
            "anonymous-binding-one-12345678901234567890",
            "anonymous-login-state-two",
            "anonymous-csrf-two",
            "anonymous-binding-two-12345678901234567890"
        )
        every { oidcService.generateNonce() } returns "login-nonce"
        every { oidcService.generateCodeVerifier() } returns "login-verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "login-challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()

        application {
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val firstLogin = client.get("/bff/login")
        val oldSessionCookie = cookieHeader(firstLogin)
        now.addAndGet(11)
        val secondLogin = client.get("/bff/login")
        val oldSessionProbe = client.get("/bff/user") {
            header(HttpHeaders.Cookie, oldSessionCookie)
        }

        assertEquals(HttpStatusCode.Found, firstLogin.status)
        assertEquals(HttpStatusCode.Found, secondLogin.status)
        assertEquals(HttpStatusCode.Unauthorized, oldSessionProbe.status)
    }

    @Test
    fun `failed login setup preserves the authenticated session`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } returns "new-login-state"
        every { oidcService.generateNonce() } returns "new-login-nonce"
        every { oidcService.generateCodeVerifier() } returns "new-login-verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "new-login-challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns
            ValidationError("provider setup failure").left()
        val storage = InMemoryKbffSessionStorage()
        val existingSession = KbffSession(
            sessionId = "existing-authenticated-session",
            accessToken = "active-access-token",
            expiresAt = System.currentTimeMillis() + 60_000,
            csrfToken = "active-csrf-token"
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(existingSession.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val existingCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val loginResponse = client.get("/bff/login") {
            header(HttpHeaders.Cookie, existingCookie)
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, existingCookie)
        }

        assertEquals(HttpStatusCode.BadRequest, loginResponse.status)
        assertEquals(HttpStatusCode.OK, userResponse.status)
    }

    @Test
    fun `login rejects value-based session configuration`() = testApplication {
        application {
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION")
            }
            routing {
                kbffAuthRoutes(mockk(), testAuthConfiguration())
            }
        }

        val response = createClient { followRedirects = false }.get("/bff/login")

        assertEquals(HttpStatusCode.InternalServerError, response.status)
    }

    @Test
    fun `test callback success`() = testApplication {
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService)
        val now = System.currentTimeMillis()
        val updatedSession = KbffSession(
            sessionId = "domain-session-id",
            accessToken = "access-token",
            idToken = "id-token",
            expiresAt = now + 60_000,
            claims = listOf(KbffClaim("sub", "user-123"))
        )
        val storage = InMemoryKbffSessionStorage()

        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery {
            oidcService.getUserInfoClaims("access-token", "user-123")
        } returns listOf(KbffClaim("sub", "user-123"), KbffClaim("given_name", "John")).right()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin("/bff/login?returnUrl=%2Fdashboard")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("/dashboard")
    }

    @Test
    fun `callback rejects a session without nonce before token exchange`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        configureLogin(oidcService, nonce = "")

        application {
            val config = testAuthConfiguration()
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin()
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }

        assertEquals(HttpStatusCode.BadRequest, response.status)
        coVerify(exactly = 0) { oidcService.exchangeCodeForTokens(any(), any(), any()) }
    }

    @Test
    fun `callback validation failure does not establish an authenticated session`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        configureLogin(oidcService)
        coEvery {
            oidcService.exchangeCodeForTokens("code123", "verifier789", any())
        } returns ValidationError("ID token validation failed").left()

        application {
            val config = testAuthConfiguration()
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/session-probe") {
                    call.respondText(call.sessions.get<KbffSession>()?.accessToken ?: "none")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin()
        val callbackResponse = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }
        val probeResponse = client.get("/session-probe")

        assertEquals(HttpStatusCode.BadRequest, callbackResponse.status)
        assertEquals("none", probeResponse.bodyAsText())
        coVerify(exactly = 1) { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) }
    }

    @Test
    fun `callback rejects userinfo subject mismatch without establishing session`() = testApplication {
        val now = System.currentTimeMillis()
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        configureLogin(oidcService)
        val updatedSession = KbffSession(
            sessionId = "userinfo-session",
            accessToken = "access-token",
            idToken = "id-token",
            expiresAt = now + 60_000,
            claims = listOf(KbffClaim("sub", "expected-user"))
        )
        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery {
            oidcService.getUserInfoClaims("access-token", "expected-user")
        } returns ValidationError("secret-provider-host-sentinel").left()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/session-probe") {
                    call.respondText(call.sessions.get<KbffSession>()?.accessToken ?: "none")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin()
        val callbackResponse = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }
        val sessionProbe = client.get("/session-probe")

        assertEquals(HttpStatusCode.BadRequest, callbackResponse.status)
        assertFalse(callbackResponse.bodyAsText().contains("secret-provider-host-sentinel"))
        assertEquals("none", sessionProbe.bodyAsText())
        coVerify(exactly = 0) { oidcService.getUserInfoClaims("access-token", "unexpected-user") }
    }

    @Test
    fun `concurrent callbacks consume a login transaction only once`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        configureLogin(oidcService)
        val now = System.currentTimeMillis()
        val updatedSession = KbffSession(
            sessionId = "domain-session-id",
            accessToken = "access-token",
            idToken = "id-token",
            expiresAt = now + 60_000,
            claims = listOf(KbffClaim("sub", "user-123"))
        )
        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } coAnswers {
            delay(50.milliseconds)
            updatedSession.right()
        }
        coEvery {
            oidcService.getUserInfoClaims("access-token", "user-123")
        } returns emptyList<KbffClaim>().right()

        application {
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin()
        val callbackUrl = "/signin-oidc?code=code123&state=state123"
        val responses = coroutineScope {
            val first = async {
                client.get(callbackUrl) { header(HttpHeaders.Cookie, loginCookie) }
            }
            val second = async {
                client.get(callbackUrl) { header(HttpHeaders.Cookie, loginCookie) }
            }
            listOf(first.await(), second.await())
        }

        assertEquals(1, responses.count { it.status == HttpStatusCode.Found })
        assertEquals(1, responses.count { it.status == HttpStatusCode.BadRequest })
        coVerify(exactly = 1) { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) }
    }

    @Test
    fun `callback rotates server-side session identifier`() = testApplication {
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService)
        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns KbffSession(
            sessionId = "domain-session-id",
            accessToken = "access-token-secret",
            idToken = "id-token-secret",
            refreshToken = "refresh-token-secret",
            expiresAt = System.currentTimeMillis() + 60_000,
            claims = listOf(
                KbffClaim("sub", "user-123"),
                KbffClaim("private_claim", "private-claim-secret")
            )
        ).right()
        coEvery {
            oidcService.getUserInfoClaims("access-token-secret", "user-123")
        } returns emptyList<KbffClaim>().right()

        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val existingSession = KbffSession(
            sessionId = "existing-auth-session",
            accessToken = "existing-access-token",
            expiresAt = now + 60_000,
            csrfToken = "existing-csrf-token",
            claims = listOf(KbffClaim("sub", "existing-user"))
        )
        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration().apply { environment(isProduction = true) }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("__Host-KBFF_SESSION", storage) {
                    cookie.path = "/"
                    cookie.httpOnly = true
                    cookie.secure = true
                    cookie.maxAgeInSeconds = 0
                    cookie.extensions["SameSite"] = "Lax"
                }
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(existingSession.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(
                    oidcService, config, sessionStorage = storage,
                    loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                    loginClientKeyResolver = { "test-client" },
                    loginCoordinator = testCoordinatorWithDistributedSupport()
                )
                get("/session-probe") {
                    call.respondText(call.sessions.get<KbffSession>()?.accessToken ?: "none")
                }
            }
        }

        val client = createClient { followRedirects = false }
        val existingCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!
            .substringBefore(";")
        val loginCookie = client.startLogin(existingSessionCookie = existingCookie)

        val callbackResponse = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, "$existingCookie; $loginCookie")
        }
        val setCookies = callbackResponse.headers.getAll(HttpHeaders.SetCookie).orEmpty()
        val authenticatedCookie = setCookies
            .firstOrNull { it.startsWith("__Host-KBFF_SESSION=") }
            ?.substringBefore(";")
            ?: error("Callback response did not set a session cookie")
        val clearedBindingCookie = setCookies
            .firstOrNull { it.startsWith("__Host-KBFF_LOGIN_BINDING=") }
            ?: error("Callback response did not clear the login binding cookie")
        expectThat(clearedBindingCookie).contains("Max-Age=0")

        assertEquals(HttpStatusCode.Found, callbackResponse.status)
        assertNotEquals(existingCookie, authenticatedCookie)
        listOf("access-token-secret", "id-token-secret", "refresh-token-secret", "private-claim-secret")
            .forEach { secret ->
                assertFalse(authenticatedCookie.contains(secret), "Session cookie exposed $secret")
            }

        val authenticatedResponse = client.get("/session-probe") {
            header(HttpHeaders.Cookie, authenticatedCookie)
        }
        assertEquals("access-token-secret", authenticatedResponse.bodyAsText())

        val oldIdentifierResponse = client.get("/session-probe") {
            header(HttpHeaders.Cookie, existingCookie)
        }
        assertEquals("none", oldIdentifierResponse.bodyAsText())

        val tamperedCookie = authenticatedCookie.replaceAfter("=", "unknown-session-id")
        val tamperedResponse = client.get("/session-probe") {
            header(HttpHeaders.Cookie, tamperedCookie)
        }
        assertEquals("none", tamperedResponse.bodyAsText())
    }

    @Test
    fun `test callback success should not redirect back to callback path`() = testApplication {
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService)
        val now = System.currentTimeMillis()
        val updatedSession = KbffSession(
            sessionId = "domain-session-id",
            accessToken = "access-token",
            idToken = "id-token",
            expiresAt = now + 60_000,
            claims = listOf(KbffClaim("sub", "user-123"))
        )
        val storage = InMemoryKbffSessionStorage()

        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery {
            oidcService.getUserInfoClaims("access-token", "user-123")
        } returns emptyList<KbffClaim>().right()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin("/bff/login?returnUrl=%2Fsignin-oidc")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("/")
    }

    @Test
    fun `test callback success should redirect to fallback for unsafe external return url`() = testApplication {
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService)
        val now = System.currentTimeMillis()
        val updatedSession = KbffSession(
            sessionId = "domain-session-id",
            accessToken = "access-token",
            idToken = "id-token",
            expiresAt = now + 60_000,
            claims = listOf(KbffClaim("sub", "user-123"))
        )
        val storage = InMemoryKbffSessionStorage()

        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery {
            oidcService.getUserInfoClaims("access-token", "user-123")
        } returns emptyList<KbffClaim>().right()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val loginCookie = client.startLogin("/bff/login?returnUrl=https%3A%2F%2Fevil.example%2Fphish")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("/")
    }

    @Test
    fun `test user endpoint`() = testApplication {
        val oidcService = mockk<OidcService>()
        val session = KbffSession(
            sessionId = "sid123",
            accessToken = "at",
            csrfToken = "test-csrf-token",
            claims = listOf(
                KbffClaim("name", "John Doe"),
                KbffClaim("email", "john@example.com"),
                KbffClaim("role", "user"),
                KbffClaim("private_claim", "sensitive-claim-sentinel"),
                KbffClaim("bff:logout_url", "https://attacker.example/logout")
            ),
            userInfoClaims = listOf(
                KbffClaim("role", "admin"),
                KbffClaim("name", "John Doe") // Duplicate
            )
        )
        val storage = InMemoryKbffSessionStorage()

        val client = createClient {
            install(io.ktor.client.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
        }

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration().apply {
                security {
                    enableCsrf = false
                }
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
        expectThat(response.headers[HttpHeaders.CacheControl]).isEqualTo("no-store")
        val body = response.body<kotlinx.serialization.json.JsonObject>()
        val claims = body["claims"] as JsonArray
        expectThat(claims).hasSize(5) // name, email, role (user), role (admin)

        val nameClaims = claims.filter { it.jsonObject["type"]?.jsonPrimitive?.content == "name" }
        expectThat(nameClaims).hasSize(1)
        expectThat(nameClaims[0].jsonObject["value"]?.jsonPrimitive?.content).isEqualTo("John Doe")

        val roleClaims = claims.filter { it.jsonObject["type"]?.jsonPrimitive?.content == "role" }
        expectThat(roleClaims).hasSize(2)
        val roleValues = roleClaims.map { it.jsonObject["value"]?.jsonPrimitive?.content }.toSet()
        expectThat(roleValues).contains("user", "admin")

        val logoutUrl = claims.single {
            it.jsonObject["type"]?.jsonPrimitive?.content == "bff:logout_url"
        }.jsonObject["value"]?.jsonPrimitive?.content
        expectThat(logoutUrl).isEqualTo("/bff/logout")
        assertFalse(body.toString().contains("sensitive-claim-sentinel"))

        expectThat(body["csrfToken"]?.jsonPrimitive?.content).isEqualTo(session.csrfToken)
    }

    @Test
    fun `user endpoint rejects value-based session`() = testApplication {
        val session = KbffSession(
            sessionId = "forged-session",
            accessToken = "forged-access-token",
            claims = listOf(KbffClaim("name", "Forged User"))
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION") {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffAuthRoutes(mockk(), config)
            }
        }

        val response = createClient { followRedirects = false }.get("/bff/user") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.Unauthorized, response.status)
    }

    @Test
    fun `post logout invalidates local session when provider logout setup fails`() = testApplication {
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.getLogoutUrl("id-token") } returns MetadataUnavailableError("provider unavailable").left()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "logout-session",
            accessToken = "access-token",
            idToken = "id-token",
            csrfToken = "csrf-token"
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val logoutResponse = client.post("/bff/logout") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-CSRF", "csrf-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.BadGateway, logoutResponse.status)
        assertEquals("no-store", logoutResponse.headers[HttpHeaders.CacheControl])
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
    }

    @Test
    fun `get logout is not supported and does not invalidate local session`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "logout-session",
            accessToken = "access-token",
            idToken = "id-token",
            csrfToken = "csrf-token"
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val logoutResponse = client.get("/bff/logout?sid=csrf-token") {
            header(HttpHeaders.Cookie, sessionCookie)
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.MethodNotAllowed, logoutResponse.status)
        assertEquals(HttpStatusCode.OK, userResponse.status)
        coVerify(exactly = 0) { oidcService.getLogoutUrl(any()) }
    }

    @Test
    fun `post logout csrf failure preserves local session`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "logout-session",
            accessToken = "access-token",
            idToken = "id-token",
            csrfToken = "csrf-token"
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val logoutResponses = listOf(null, "wrong-token", "stale-token").map { csrfToken ->
            client.post("/bff/logout") {
                header(HttpHeaders.Cookie, sessionCookie)
                header(HttpHeaders.Accept, ContentType.Application.Json.toString())
                csrfToken?.let { header("X-CSRF", it) }
            }
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        logoutResponses.forEach { assertEquals(HttpStatusCode.Forbidden, it.status) }
        logoutResponses.forEach { assertEquals("no-store", it.headers[HttpHeaders.CacheControl]) }
        assertEquals(HttpStatusCode.OK, userResponse.status)
        coVerify(exactly = 0) { oidcService.getLogoutUrl(any()) }
    }

    @Test
    fun `test logout`() = testApplication {
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.getLogoutUrl(any()) } returns "https://auth.com/logout".right()
        val storage = InMemoryKbffSessionStorage()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                })
            }
            val session = KbffSession(
                sessionId = "sid",
                accessToken = "access-token",
                idToken = "id-token",
                csrfToken = "csrf-token"
            )
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.post("/bff/logout") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-CSRF", "csrf-token")
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("https://auth.com/logout")
        expectThat(response.headers[HttpHeaders.CacheControl]).isEqualTo("no-store")
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
    }

    @Test
    fun `post logout returns no-store JSON navigation target when requested`() = testApplication {
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.getLogoutUrl("id-token") } returns "https://auth.com/logout?id_token_hint=secret".right()
        val storage = InMemoryKbffSessionStorage()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(
                        KbffSession(
                            sessionId = "json-logout-session",
                            accessToken = "access-token",
                            idToken = "id-token",
                            csrfToken = "csrf-token"
                        ).asActiveTestSession()
                    )
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val logoutResponse = client.post("/bff/logout") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-CSRF", "csrf-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }
        val redirectUrl = Json.parseToJsonElement(logoutResponse.bodyAsText())
            .jsonObject["redirectUrl"]?.jsonPrimitive?.content

        assertEquals(HttpStatusCode.OK, logoutResponse.status)
        assertEquals(
            ContentType.Application.Json.toString(),
            logoutResponse.headers[HttpHeaders.ContentType]?.substringBefore(';')
        )
        assertEquals("no-store", logoutResponse.headers[HttpHeaders.CacheControl])
        assertEquals(null, logoutResponse.headers[HttpHeaders.Location])
        assertEquals("https://auth.com/logout?id_token_hint=secret", redirectUrl)
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
    }

    @Test
    fun `post logout returns local fallback as JSON when provider logout is not configured`() = testApplication {
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.getLogoutUrl("id-token") } returns null.right()
        val storage = InMemoryKbffSessionStorage()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(
                        KbffSession(
                            sessionId = "local-logout-session",
                            accessToken = "access-token",
                            idToken = "id-token",
                            csrfToken = "csrf-token"
                        ).asActiveTestSession()
                    )
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val logoutResponse = client.post("/bff/logout") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-CSRF", "csrf-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }
        val redirectUrl = Json.parseToJsonElement(logoutResponse.bodyAsText())
            .jsonObject["redirectUrl"]?.jsonPrimitive?.content

        assertEquals(HttpStatusCode.OK, logoutResponse.status)
        assertEquals("/", redirectUrl)
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
        coVerify(exactly = 1) { oidcService.getLogoutUrl("id-token") }
    }

    @Test
    fun `login flood does not starve authenticated session store and returns 503 when login capacity is exhausted`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateCodeVerifier() } returns "verifier789"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge012"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.com/login".right()

        val authStorage = InMemoryKbffSessionStorage(maxSessions = 1)
        val loginStorage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            idleTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            absoluteTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", authStorage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(
                        KbffSession(
                            sessionId = "auth-session",
                            accessToken = "access-token",
                            csrfToken = "csrf-token"
                        ).asActiveTestSession()
                    )
                    call.respondText("ok")
                }
                kbffAuthRoutes(
                    oidcService,
                    config,
                    sessionStorage = authStorage,
                    loginTransactionStorage = loginStorage
                )
            }
        }

        val client = createClient { followRedirects = false }
        val firstLogin = client.get("/bff/login")
        val secondLogin = client.get("/bff/login")
        val seedResponse = client.get("/seed-session")

        assertEquals(HttpStatusCode.Found, firstLogin.status)
        expectThat(firstLogin.headers[HttpHeaders.SetCookie].orEmpty()).contains("Max-Age=${LOGIN_TRANSACTION_TTL_MILLIS / 1000}")
        assertEquals(HttpStatusCode.ServiceUnavailable, secondLogin.status)
        assertEquals(HttpStatusCode.OK, seedResponse.status)
    }

    @Test
    fun `login transaction expires after short login-flow TTL`() = testApplication {
        val now = AtomicLong(1_000L)
        val oidcService = mockk<OidcService>()
        configureLogin(oidcService, state = "expiring-state")

        val authStorage = InMemoryKbffSessionStorage()
        val loginStorage = InMemoryKbffSessionStorage(
            idleTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            absoluteTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            clockMillis = now::get
        )

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", authStorage)
            }
            routing {
                kbffAuthRoutes(
                    oidcService,
                    config,
                    sessionStorage = authStorage,
                    loginTransactionStorage = loginStorage
                )
            }
        }

        val client = createClient { followRedirects = false }
        val loginResponse = client.get("/bff/login")
        val bindingCookie = cookieHeader(loginResponse)

        now.addAndGet(LOGIN_TRANSACTION_TTL_MILLIS + 1L)
        val callbackResponse = client.get("/signin-oidc?code=abc&state=expiring-state") {
            header(HttpHeaders.Cookie, bindingCookie)
        }

        assertEquals(HttpStatusCode.BadRequest, callbackResponse.status)
    }

    @Test
    fun `sequential logins issue distinct binding cookies even when client sends existing binding`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateCodeVerifier() } returns "verifier789"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge012"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.com/login".right()
        val storage = InMemoryKbffSessionStorage()

        application {
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val firstResponse = client.get("/bff/login")
        val firstCookies = cookieHeader(firstResponse)
        val secondResponse = client.get("/bff/login") {
            header(HttpHeaders.Cookie, firstCookies)
        }

        assertNotEquals(
            cookieValue(firstResponse, "KBFF_LOGIN_BINDING"),
            cookieValue(secondResponse, "KBFF_LOGIN_BINDING")
        )
        assertEquals(
            cookieValue(firstResponse, "KBFF_BROWSER_GENERATION"),
            cookieValue(secondResponse, "KBFF_BROWSER_GENERATION")
        )
    }

    @Test
    fun `callback fails closed when token response omits access token or has invalid expiry`() {
        val now = System.currentTimeMillis()
        val cases = listOf(
            "missing-access-token" to KbffSession(
                sessionId = "s1",
                accessToken = null,
                expiresAt = now + 60_000,
                claims = listOf(KbffClaim("sub", "user-123"))
            ),
            "missing-expiry" to KbffSession(
                sessionId = "s2",
                accessToken = "access-token",
                expiresAt = null,
                claims = listOf(KbffClaim("sub", "user-123"))
            ),
            "expired-token" to KbffSession(
                sessionId = "s3",
                accessToken = "access-token",
                expiresAt = now - 1_000,
                claims = listOf(KbffClaim("sub", "user-123"))
            )
        )

        for ([caseName, tokenSession] in cases) {
            val oidcService = mockk<OidcService>()
            configureLogin(oidcService, state = "state-$caseName")
            coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns tokenSession.right()
            val storage = InMemoryKbffSessionStorage()

            testApplication {
                application {
                    install(ContentNegotiation) {
                        json()
                    }
                    val config = testAuthConfiguration()
                    install(Sessions) {
                        cookie<KbffSession>("KBFF_SESSION", storage)
                    }
                    routing {
                        kbffAuthRoutes(oidcService, config, sessionStorage = storage)
                        get("/session-probe") {
                            call.respondText(call.sessions.get<KbffSession>()?.accessToken ?: "none")
                        }
                    }
                }

                val testClient = createClient { followRedirects = false }
                val loginCookie = testClient.startLogin()
                val callbackResponse = testClient.get("/signin-oidc?code=code123&state=state-$caseName") {
                    header(HttpHeaders.Cookie, loginCookie)
                }

                assertEquals(HttpStatusCode.Unauthorized, callbackResponse.status, "Unexpected status for $caseName")
                assertEquals(
                    null,
                    callbackResponse.headers.getAll(HttpHeaders.SetCookie)?.firstOrNull { it.startsWith("KBFF_SESSION=") },
                    "Should not set session cookie for $caseName"
                )
            }
        }
    }

    @Test
    fun `delayed session write paused before persistence cannot recreate a logged-out session`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns null.right()
        val delegateStorage = InMemoryKbffSessionStorage()
        val writeStarted = CompletableDeferred<Unit>()
        val releaseWrite = CompletableDeferred<Unit>()
        val gateArmed = AtomicBoolean(false)
        val gatedStorage = object : KbffRefreshSessionStorage by delegateStorage {
            override suspend fun write(id: String, value: String) {
                if (gateArmed.compareAndSet(true, false)) {
                    writeStarted.complete(Unit)
                    releaseWrite.await()
                }
                delegateStorage.write(id, value)
            }
        }
        val session = KbffSession(
            sessionId = "paused-write-session",
            accessToken = "access-token",
            refreshToken = "refresh-token",
            csrfToken = "csrf-token",
            claims = listOf(KbffClaim("sub", "user-123"))
        ).asActiveTestSession()
        val config = testAuthConfiguration()

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", gatedStorage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respondText("seeded")
                }
                post("/touch-session") {
                    val existing = call.sessions.get<KbffSession>() ?: return@post call.respond(HttpStatusCode.Unauthorized)
                    call.sessions.set(existing.copy(lastAccessedAt = System.currentTimeMillis()))
                    call.respondText("touched")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = gatedStorage)
            }
        }

        val testClient = createClient { followRedirects = false }
        val sessionCookie = testClient.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")

        gateArmed.set(true)
        coroutineScope {
            val delayedWriteJob = async {
                runCatching {
                    testClient.post("/touch-session") {
                        header(HttpHeaders.Cookie, sessionCookie)
                        header("X-CSRF", "csrf-token")
                    }
                }
            }
            withTimeout(5_000.milliseconds) { writeStarted.await() }

            val logoutResponse = testClient.post("/bff/logout") {
                header(HttpHeaders.Cookie, sessionCookie)
                header("X-CSRF", "csrf-token")
                header(HttpHeaders.Accept, ContentType.Application.Json.toString())
            }
            assertEquals(HttpStatusCode.OK, logoutResponse.status)

            releaseWrite.complete(Unit)
            val delayedWriteOutcome = withTimeout(5_000.milliseconds) { delayedWriteJob.await() }
            assertTrue(
                delayedWriteOutcome.isFailure || delayedWriteOutcome.getOrNull()?.status == HttpStatusCode.InternalServerError,
                "Expected paused write after logout to be rejected, got $delayedWriteOutcome"
            )
        }

        val userResponse = testClient.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
    }

    @Test
    fun `user endpoint rejects session with blank sessionId`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val blankSession = KbffSession(
            sessionId = "   ",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        application {
            install(ContentNegotiation) { json() }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-blank") {
                    call.sessions.set(blankSession)
                    call.respondText("seeded")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val testClient = createClient { followRedirects = false }
        val cookie = testClient.get("/seed-blank").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = testClient.get("/bff/user") {
            header(HttpHeaders.Cookie, cookie)
        }
        assertEquals(HttpStatusCode.Unauthorized, response.status)
    }

    @Test
    fun `user endpoint refreshes expired access token when valid refresh token is present instead of revoking session`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val expiredAccessSession = KbffSession(
            sessionId = "refreshable-user-session",
            accessToken = "expired-access",
            refreshToken = "valid-refresh-1",
            csrfToken = "csrf-user-refresh",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000,
            claims = listOf(KbffClaim("sub", "user-42"), KbffClaim("name", "Alice"))
        )
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.refreshTokens("valid-refresh-1", any()) } returns expiredAccessSession.copy(
            accessToken = "fresh-access",
            refreshToken = "valid-refresh-2",
            expiresAt = now + 120_000
        ).right()

        application {
            install(ContentNegotiation) { json() }
            val config = testAuthConfiguration()
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-refreshable") {
                    call.sessions.set(expiredAccessSession)
                    call.respondText("seeded")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val testClient = createClient { followRedirects = false }
        val cookie = testClient.get("/seed-refreshable").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val transportId = cookie.substringAfter("=")

        val response = testClient.get("/bff/user") {
            header(HttpHeaders.Cookie, cookie)
        }
        assertEquals(HttpStatusCode.OK, response.status)
        assertTrue(response.bodyAsText().contains("Alice"))
        assertTrue(storage.readSession(transportId).isRight())
    }

    @Test
    fun `login ignores nonexistent and oversized session cookies without exhausting parent session tracking`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()

        val authStorage = InMemoryKbffSessionStorage()
        val loginStorage = InMemoryKbffSessionStorage(
            maxSessions = 50,
            idleTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            absoluteTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            trackRevokedSessionIds = false
        )
        val config = testAuthConfiguration()

        lateinit var appRef: Application
        application {
            appRef = this
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", authStorage) }
            routing {
                get("/seed-active") {
                    call.sessions.set(
                        KbffSession(
                            sessionId = "valid-parent-sid",
                            accessToken = "token",
                            csrfToken = "csrf"
                        ).asActiveTestSession()
                    )
                    call.respondText("ok")
                }
                kbffAuthRoutes(
                    oidcService = oidcService,
                    configuration = config,
                    sessionStorage = authStorage,
                    loginTransactionStorage = loginStorage,
                    loginClientKeyResolver = { call -> call.request.headers["X-Client-Key"] ?: "default" }
                )
            }
        }

        val testClient = createClient { followRedirects = false }
        // Flood with nonexistent and oversized session cookies
        repeat(15) { index ->
            val nonexistent = testClient.get("/bff/login") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=nonexistent-session-$index")
                header("X-Client-Key", "flood-$index")
            }
            assertEquals(HttpStatusCode.Found, nonexistent.status)
        }
        val oversizedCookie = "x".repeat(512)
        authStorage.write(oversizedCookie, Json.encodeToString(KbffSession("sid", accessToken = "tok").asActiveTestSession()))
        val oversizedRes = testClient.get("/bff/login") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$oversizedCookie")
            header("X-Client-Key", "oversized-client")
        }
        assertEquals(HttpStatusCode.Found, oversizedRes.status)

        val coordinator = requireNotNull(appRef.attributes.getOrNull(KbffLoginBindingCoordinatorKey)) as LoginBindingCoordinator
        // Zero parent session entries retained from nonexistent or oversized cookies
        assertEquals(0, coordinator.trackedCounts().third)

        // Oversized returnUrl (> 2048 chars) normalizes to "/" without 500 error
        val hugeReturnUrl = "/" + "a".repeat(40_000)
        assertEquals("/", normalizeReturnUrl(hugeReturnUrl, "/signin-oidc"))
        val hugeUrlLogin = testClient.get("/bff/login?returnUrl=$hugeReturnUrl") {
            header("X-Client-Key", "huge-return-url-client")
        }
        assertEquals(HttpStatusCode.Found, hugeUrlLogin.status)

        // LoginAdmissionController bounds stored client keys to MAX_LOGIN_CLIENT_KEY_LENGTH
        val admission = LoginAdmissionController()
        assertTrue(admission.allow("c".repeat(2_000)))
        assertEquals(listOf(MAX_LOGIN_CLIENT_KEY_LENGTH), admission.trackedKeyLengths())
    }

    @Test
    fun `login transaction write size and capacity failures return 503 and roll back bindings browsers and parents`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()

        val authStorage = InMemoryKbffSessionStorage()
        // Tiny maxSessionBytes forces IllegalArgumentException on write
        val tinySizeLoginStorage = InMemoryKbffSessionStorage(
            maxSessions = 10,
            maxSessionBytes = 32,
            idleTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            absoluteTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            trackRevokedSessionIds = false
        )
        val config = testAuthConfiguration()
        lateinit var appRef: Application

        application {
            appRef = this
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", authStorage) }
            routing {
                get("/seed-parent") {
                    call.sessions.set(
                        KbffSession(
                            sessionId = "parent-sid",
                            accessToken = "token",
                            csrfToken = "csrf"
                        ).asActiveTestSession()
                    )
                    call.respondText("ok")
                }
                kbffAuthRoutes(
                    oidcService = oidcService,
                    configuration = config,
                    sessionStorage = authStorage,
                    loginTransactionStorage = tinySizeLoginStorage
                )
            }
        }

        val testClient = createClient { followRedirects = false }
        val parentCookie = testClient.get("/seed-parent").headers[HttpHeaders.SetCookie]!!.substringBefore(";")

        val sizeFailed = testClient.get("/bff/login") {
            header(HttpHeaders.Cookie, parentCookie)
        }
        assertEquals(HttpStatusCode.ServiceUnavailable, sizeFailed.status)
        val coordinator = requireNotNull(appRef.attributes.getOrNull(KbffLoginBindingCoordinatorKey)) as LoginBindingCoordinator
        assertEquals(Triple(0, 0, 0), coordinator.trackedCounts())

        // Also verify capacity failure rollback directly with maxSessions = 1
        val capacityLoginStorage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            idleTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            absoluteTimeoutMillis = LOGIN_TRANSACTION_TTL_MILLIS,
            trackRevokedSessionIds = false
        )
        capacityLoginStorage.write("occupied", "value")
        val unitCoordinator = LoginBindingCoordinator()
        assertTrue(unitCoordinator.register("b1", "br1", "parent-1"))
        assertEquals(Triple(1, 1, 1), unitCoordinator.trackedCounts())
        assertFailsWith<com.knowledgespike.feature.kbff.data.repository.SessionCapacityExceededException> {
            capacityLoginStorage.write("second", "value")
        }
        unitCoordinator.rollback("b1")
        assertEquals(Triple(0, 0, 0), unitCoordinator.trackedCounts())
    }

    @Test
    fun `re-login callback revokes prior session even when claimed refresh commits mid-callback`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val priorTransportId = "prior-claimed-mid-commit"
        val serializer = object : SessionSerializer<KbffSession> {
            override fun deserialize(text: String) = Json.decodeFromString(KbffSession.serializer(), text)
            override fun serialize(session: KbffSession) = Json.encodeToString(KbffSession.serializer(), session)
        }
        val priorSession = KbffSession(
            sessionId = "prior-sid",
            accessToken = "old-access",
            refreshToken = "old-refresh",
            csrfToken = "old-csrf",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        storage.write(priorTransportId, serializer.serialize(priorSession))
        val snap = requireNotNull(storage.readRefreshSnapshot(priorTransportId))
        val claim = requireNotNull(storage.claimRefresh(priorTransportId, snap.generation, snap.refreshGeneration))

        val exchangeStarted = CompletableDeferred<Unit>()
        val allowExchange = CompletableDeferred<Unit>()
        val stateHolder = java.util.concurrent.atomic.AtomicReference<String>()
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
            stateHolder.set(firstArg())
            "https://auth.example.com/authorize".right()
        }
        coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
        coEvery { oidcService.exchangeCodeForTokens("mid-commit-code", any(), any()) } coAnswers {
            exchangeStarted.complete(Unit)
            allowExchange.await()
            KbffSession(
                sessionId = "new-sid",
                accessToken = "new-access",
                expiresAt = System.currentTimeMillis() + 60_000,
                claims = listOf(KbffClaim("sub", "user-1"))
            ).right()
        }
        coEvery { oidcService.getUserInfoClaims(any(), any()) } returns emptyList<KbffClaim>().right()

        val config = testAuthConfiguration()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) { this.serializer = serializer }
            }
            routing { kbffAuthRoutes(oidcService, config, sessionStorage = storage) }
        }

        val testClient = createClient { followRedirects = false }
        val loginRes = testClient.get("/bff/login") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$priorTransportId")
        }
        val loginCookies = loginRes.headers.getAll(HttpHeaders.SetCookie).orEmpty()
            .map { it.substringBefore(";") }
            .filterNot { it.startsWith("KBFF_SESSION=") }
            .joinToString("; ")

        coroutineScope {
            val callbackDeferred = async {
                testClient.get("/signin-oidc?code=mid-commit-code&state=${stateHolder.get()}") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$priorTransportId; $loginCookies")
                }
            }
            exchangeStarted.await()

            // Refresh commits mid-callback after claimedPriorContext was captured
            assertTrue(
                storage.commitRefresh(
                    priorTransportId,
                    claim,
                    serializer.serialize(priorSession.copy(accessToken = "rotated-mid-callback"))
                )
            )
            allowExchange.complete(Unit)

            val callbackRes = callbackDeferred.await()
            assertEquals(HttpStatusCode.Found, callbackRes.status)
        }

        assertTrue(storage.readSession(priorTransportId).isLeft(), "Prior session must be revoked even if refresh committed mid-callback")
    }

    @Test
    fun `logout completes with 200 cleared cookies and revoked storage when refresh commits mid-logout`() = testApplication {
        val delegate = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val transportId = "logout-mid-commit-transport"
        val serializer = object : SessionSerializer<KbffSession> {
            override fun deserialize(text: String) = Json.decodeFromString(KbffSession.serializer(), text)
            override fun serialize(session: KbffSession) = Json.encodeToString(KbffSession.serializer(), session)
        }
        val initialSession = KbffSession(
            sessionId = "logout-mid-commit-sid",
            accessToken = "old-access",
            refreshToken = "old-refresh",
            csrfToken = "csrf-mid-commit",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        delegate.write(transportId, serializer.serialize(initialSession))
        val snap = requireNotNull(delegate.readRefreshSnapshot(transportId))
        val claim = requireNotNull(delegate.claimRefresh(transportId, snap.generation, snap.refreshGeneration))

        val racingStorage = object : KbffRefreshSessionStorage by delegate {
            override suspend fun invalidateClaimedSession(
                id: String,
                snapshot: com.knowledgespike.feature.kbff.domain.repository.KbffClaimedSessionSnapshot
            ): Boolean {
                // Simulate the in-flight refresh committing right after resolveLogoutSessionContext
                assertTrue(
                    delegate.commitRefresh(
                        id,
                        claim,
                        serializer.serialize(initialSession.copy(accessToken = "committed-just-before-revoke"))
                    )
                )
                return delegate.invalidateClaimedSession(id, snapshot)
            }
        }

        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns "https://idp.example.com/logout".right()
        val config = testAuthConfiguration()

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", racingStorage) { this.serializer = serializer }
            }
            routing { kbffAuthRoutes(oidcService, config, sessionStorage = racingStorage) }
        }

        val testClient = createClient { followRedirects = false }
        val response = testClient.post("/bff/logout") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
            header("X-CSRF", "csrf-mid-commit")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }

        assertEquals(HttpStatusCode.OK, response.status)
        val setCookies = response.headers.getAll(HttpHeaders.SetCookie).orEmpty()
        assertTrue(setCookies.any { it.startsWith("KBFF_SESSION=") && (it.contains("Max-Age=0") || it.contains("Expires=")) })
        assertTrue(delegate.readSession(transportId).isLeft())
    }

    @Test
    fun `user endpoint enforces Fetch-Metadata guards always sets nosniff and fails closed on missing csrfToken`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        val storage = InMemoryKbffSessionStorage()
        val validSession = KbffSession(
            sessionId = "sid-fetch-meta",
            accessToken = "access-token",
            csrfToken = "valid-csrf-token",
            claims = listOf(KbffClaim("sub", "user-1"), KbffClaim("name", "Alice"))
        ).asActiveTestSession()
        val nullCsrfSession = validSession.copy(sessionId = "sid-null-csrf", csrfToken = null)
        val blankCsrfSession = validSession.copy(sessionId = "sid-blank-csrf", csrfToken = "   ")

        application {
            install(ContentNegotiation) { json() }
            // Deliberately do NOT install installKbffSecurityHeaders to verify auth routes set nosniff directly
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed-valid") {
                    call.sessions.set(validSession)
                    call.respondText("ok")
                }
                get("/seed-null-csrf") {
                    call.sessions.set(nullCsrfSession)
                    call.respondText("ok")
                }
                get("/seed-blank-csrf") {
                    call.sessions.set(blankCsrfSession)
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }

        val testClient = createClient { followRedirects = false }
        val validCookie = testClient.get("/seed-valid").headers[HttpHeaders.SetCookie]!!.substringBefore(";")

        listOf(
            "Sec-Fetch-Site" to "cross-site",
            "Sec-Fetch-Site" to "same-site",
            "Sec-Fetch-Dest" to "document",
            "Sec-Fetch-Dest" to "iframe",
            "Sec-Fetch-Dest" to "frame",
            "Sec-Fetch-Dest" to "embed",
            "Sec-Fetch-Dest" to "object"
        ).forEach { (headerName, headerValue) ->
            val rejected = testClient.get("/bff/user") {
                header(HttpHeaders.Cookie, validCookie)
                header(headerName, headerValue)
            }
            assertEquals(HttpStatusCode.Forbidden, rejected.status, "Expected 403 for $headerName: $headerValue")
            assertEquals("nosniff", rejected.headers["X-Content-Type-Options"])
        }

        val allowed = testClient.get("/bff/user") {
            header(HttpHeaders.Cookie, validCookie)
            header("Sec-Fetch-Site", "same-origin")
            header("Sec-Fetch-Mode", "cors")
        }
        assertEquals(HttpStatusCode.OK, allowed.status)
        assertEquals("nosniff", allowed.headers["X-Content-Type-Options"])
        assertTrue(allowed.bodyAsText().contains("valid-csrf-token"))

        listOf("/seed-null-csrf", "/seed-blank-csrf").forEach { seedPath ->
            val badCookie = testClient.get(seedPath).headers[HttpHeaders.SetCookie]!!.substringBefore(";")
            val failed = testClient.get("/bff/user") {
                header(HttpHeaders.Cookie, badCookie)
            }
            assertTrue(
                failed.status == HttpStatusCode.Unauthorized || failed.status == HttpStatusCode.Forbidden,
                "Expected 401 or 403 for $seedPath, got ${failed.status}"
            )
            assertFalse(failed.bodyAsText().contains("\"csrfToken\":null"))
        }
    }

    @Test
    fun `callback rejects duplicate protocol parameters and empty error parameter without exchanging code`() = testApplication {
        val exchangeCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val stateHolder = java.util.concurrent.atomic.AtomicReference<String>()
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } answers {
            stateHolder.set(firstArg())
            "https://auth.example.com/authorize".right()
        }
        coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
        coEvery { oidcService.exchangeCodeForTokens(any(), any(), any()) } coAnswers {
            exchangeCalls.incrementAndGet()
            KbffSession(
                sessionId = "sid",
                accessToken = "at",
                expiresAt = System.currentTimeMillis() + 60_000,
                claims = listOf(KbffClaim("sub", "user-1"))
            ).right()
        }

        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing { kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage) }
        }

        val testClient = createClient { followRedirects = false }
        val queries = listOf(
            { s: String -> "code=good&code=evil&state=$s" },
            { s: String -> "code=good&state=$s&state=other" },
            { s: String -> "code=good&state=$s&iss=https://auth.example.com&iss=https://evil.example.com" },
            { s: String -> "error=access_denied&error=server_error&state=$s" },
            { s: String -> "error=&code=good&state=$s" }
        )

        queries.forEach { buildQuery ->
            val loginRes = testClient.get("/bff/login")
            val cookies = loginRes.headers.getAll(HttpHeaders.SetCookie).orEmpty()
                .joinToString("; ") { it.substringBefore(";") }
            val state = stateHolder.get()
            val callbackRes = testClient.get("/signin-oidc?${buildQuery(state)}") {
                header(HttpHeaders.Cookie, cookies)
            }
            assertEquals(HttpStatusCode.BadRequest, callbackRes.status, "Expected 400 for query ${buildQuery(state)}")
        }
        assertEquals(0, exchangeCalls.get())
    }

    @Test
    fun `normalizeReturnUrl rejects embedded double slashes and dot segments`() {
        listOf(
            "/.//evil.example.com",
            "/%2e//evil.example.com",
            "/app/../evil",
            "/app/./dashboard",
            "/app//evil",
            "/app/%2e%2e/evil"
        ).forEach { payload ->
            assertEquals("/", normalizeReturnUrl(payload, "/signin-oidc"), "Expected '/' for '$payload'")
        }
    }

    @Test
    fun `duplicate X-CSRF headers are rejected with 403 Forbidden`() = testApplication {
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns "https://idp.example.com/logout".right()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "sid-dup-csrf",
            accessToken = "access-token",
            csrfToken = "csrf-secret-123"
        ).asActiveTestSession()

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed") {
                    call.sessions.set(session)
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, testAuthConfiguration(), sessionStorage = storage)
            }
        }

        val testClient = createClient { followRedirects = false }
        val cookie = testClient.get("/seed").headers[HttpHeaders.SetCookie]!!.substringBefore(";")

        val duplicateMatching = testClient.post("/bff/logout") {
            header(HttpHeaders.Cookie, cookie)
            headers.append("X-CSRF", "csrf-secret-123")
            headers.append("X-CSRF", "csrf-secret-123")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        assertEquals(HttpStatusCode.Forbidden, duplicateMatching.status)

        val duplicateMismatched = testClient.post("/bff/logout") {
            header(HttpHeaders.Cookie, cookie)
            headers.append("X-CSRF", "csrf-secret-123")
            headers.append("X-CSRF", "attacker-token")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        assertEquals(HttpStatusCode.Forbidden, duplicateMismatched.status)

        // Single valid X-CSRF header succeeds
        val singleValid = testClient.post("/bff/logout") {
            header(HttpHeaders.Cookie, cookie)
            header("X-CSRF", "csrf-secret-123")
            header(HttpHeaders.Accept, ContentType.Application.Json.toString())
        }
        assertEquals(HttpStatusCode.OK, singleValid.status)
    }
}

private fun testAuthConfiguration(): KbffConfiguration = KbffConfiguration().apply {
    environment(isProduction = false)
    oidc {
        authority = "https://auth.example.com"
        clientId = "test-client"
        clientSecret = "test-secret"
        redirectUri = "https://app.example.com/signin-oidc"
    }
}

private fun testCoordinatorWithDistributedSupport(): KbffLoginCoordinator =
    object : KbffLoginCoordinator by LoginBindingCoordinator() {
        override val supportsDistributedCoordination: Boolean = true
    }

private object PrefixSessionTransformer : SessionTransportTransformer {
    override fun transformRead(transportValue: String): String? =
        transportValue.takeIf { it.startsWith("wrapped-") }?.removePrefix("wrapped-")

    override fun transformWrite(transportValue: String): String = "wrapped-$transportValue"
}

private fun KbffSession.asActiveTestSession(): KbffSession {
    val now = System.currentTimeMillis()
    return copy(
        expiresAt = expiresAt ?: (now + 60_000),
        createdAt = createdAt ?: now,
        lastAccessedAt = lastAccessedAt ?: now
    )
}

private fun configureLogin(
    oidcService: OidcService,
    state: String = "state123",
    nonce: String = "nonce123",
    verifier: String = "verifier789"
) {
    val bindingId = "binding-id-that-is-long-enough-123456789012"
    every { oidcService.generateState() } returnsMany listOf(
        state,
        "$state-csrf",
        bindingId,
        "$state-final-csrf"
    )
    every { oidcService.generateNonce() } returns nonce
    every { oidcService.generateCodeVerifier() } returns verifier
    every { oidcService.generateCodeChallenge(any()) } returns "challenge012"
    coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.example.com/authorize".right()
    coEvery { oidcService.validateCallbackIssuer(any()) } returns Unit.right()
}

private suspend fun io.ktor.client.HttpClient.startLogin(
    path: String = "/bff/login",
    existingSessionCookie: String? = null
): String {
    val response = get(path) {
        existingSessionCookie?.let { header(HttpHeaders.Cookie, it) }
    }
    return cookieHeader(response)
}

private fun cookieHeader(response: HttpResponse): String =
    response.headers.getAll(HttpHeaders.SetCookie).orEmpty()
        .joinToString("; ") { it.substringBefore(";") }

private fun cookieValue(response: HttpResponse, name: String): String? =
    response.headers.getAll(HttpHeaders.SetCookie).orEmpty()
        .firstOrNull { it.substringBefore('=') == name }
        ?.substringAfter('=')
        ?.substringBefore(';')
