package com.knowledgespike.feature.kbff.presentation.route

import arrow.core.right
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.repository.KbffLoginCoordinator
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import com.knowledgespike.feature.kbff.domain.service.OidcService
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.routing.routing
import io.ktor.server.sessions.Sessions
import io.ktor.server.sessions.cookie
import io.ktor.server.application.install
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.testing.testApplication
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class SingleInstanceProductionTest {
    @Test
    fun `production single instance starts login with in-memory stores`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val oidcService = mockk<OidcService>(relaxed = true)
        every { oidcService.generateState() } returnsMany listOf("state", "csrf", "binding-id-that-is-long-enough-123456789012")
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://idp.example.com/authorize".right()
        val config = KbffConfiguration().apply {
            environment(isProduction = true)
            oidc {
                authority = "https://idp.example.com"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/signin-oidc"
            }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("__Host-kbff_session", storage) {
                    cookie.path = "/"
                    cookie.httpOnly = true
                    cookie.secure = true
                    cookie.maxAgeInSeconds = null
                    cookie.extensions["SameSite"] = "Lax"
                }
            }
            routing {
                kbffAuthRoutes(
                    oidcService,
                    config,
                    sessionStorage = storage,
                    loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                    loginClientKeyResolver = { "test-client" },
                    allowSingleInstanceProduction = true
                )
            }
        }
        val response = createClient { followRedirects = false }.get("/bff/login")
        assertEquals(HttpStatusCode.Found, response.status)
    }

    @Test
    fun `production still requires explicit single instance opt in`() {
        val failure = assertFailsWith<IllegalStateException> {
            validateLoginCoordinator(productionConfiguration(), LoginBindingCoordinator())
        }

        assertContains(failure.message.orEmpty(), "shared, linearizable login coordinator")
    }

    @Test
    fun `production requires explicit login transaction storage and client key resolver`() {
        val configuration = productionConfiguration()

        val missingStorage = assertFailsWith<IllegalStateException> {
            validateExplicitProductionLoginInputs(configuration, hasLoginTransactionStorage = false, hasLoginClientKeyResolver = true)
        }
        val missingResolver = assertFailsWith<IllegalStateException> {
            validateExplicitProductionLoginInputs(configuration, hasLoginTransactionStorage = true, hasLoginClientKeyResolver = false)
        }

        assertContains(missingStorage.message.orEmpty(), "explicit login transaction storage")
        assertContains(missingResolver.message.orEmpty(), "explicit login client key resolver")
    }

    @Test
    fun `single instance production requires session revocation tracking`() {
        val failure = assertFailsWith<IllegalStateException> {
            validateLoginCoordinator(
                productionConfiguration(),
                LoginBindingCoordinator(),
                allowSingleInstanceProduction = true,
                sessionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false)
            )
        }

        assertContains(failure.message.orEmpty(), "session revocation tracking")
    }

    @Test
    fun `single instance production requires in memory session storage`() {
        val failure = assertFailsWith<IllegalStateException> {
            validateLoginCoordinator(
                productionConfiguration(),
                LoginBindingCoordinator(),
                allowSingleInstanceProduction = true,
                sessionStorage = mockk<KbffSessionStorage>(),
                loginTransactionStorage = InMemoryKbffSessionStorage()
            )
        }

        assertContains(failure.message.orEmpty(), "InMemoryKbffSessionStorage")
    }

    @Test
    fun `single instance production requires in memory login transaction storage`() {
        val failure = assertFailsWith<IllegalStateException> {
            validateLoginCoordinator(
                productionConfiguration(),
                LoginBindingCoordinator(),
                allowSingleInstanceProduction = true,
                sessionStorage = InMemoryKbffSessionStorage(),
                loginTransactionStorage = mockk<KbffSessionStorage>()
            )
        }

        assertContains(failure.message.orEmpty(), "in-memory login transaction storage")
    }

    @Test
    fun `single instance production rejects an injected process local coordinator`() {
        val coordinator = mockk<KbffLoginCoordinator>()
        every { coordinator.supportsDistributedCoordination } returns false
        val failure = assertFailsWith<IllegalStateException> {
            validateLoginCoordinator(
                productionConfiguration(),
                coordinator,
                allowSingleInstanceProduction = true,
                sessionStorage = InMemoryKbffSessionStorage(),
                loginTransactionStorage = InMemoryKbffSessionStorage()
            )
        }

        assertContains(failure.message.orEmpty(), "KBFF in-memory login coordinator")
    }

    @Test
    fun `single instance production keeps login callback and logout revocation serialized`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val loginStorage = InMemoryKbffSessionStorage(
            maxSessions = 1_000,
            idleTimeoutMillis = 5 * 60 * 1_000L,
            absoluteTimeoutMillis = 5 * 60 * 1_000L,
            trackRevokedSessionIds = false
        )
        val oidcService = mockk<OidcService>()
        val state = AtomicReference<String>()
        val exchangeStarted = CompletableDeferred<Unit>()
        val releaseExchange = CompletableDeferred<Unit>()
        val tokenSession = KbffSession(
            sessionId = "pending-session",
            accessToken = "pending-access-token",
            expiresAt = System.currentTimeMillis() + 60_000
        )
        every { oidcService.generateState() } answers { java.util.UUID.randomUUID().toString() }
        every { oidcService.generateNonce() } returns "nonce"
        every { oidcService.generateCodeVerifier() } returns "verifier"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } coAnswers {
            state.set(firstArg())
            "https://idp.example.com/authorize".right()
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
        val configuration = productionConfiguration().apply { security { enableCsrf = false } }

        application {
            install(ContentNegotiation) { json() }
            installProductionSessions(storage)
            routing {
                kbffAuthRoutes(
                    oidcService = oidcService,
                    configuration = configuration,
                    sessionStorage = storage,
                    loginTransactionStorage = loginStorage,
                    loginClientKeyResolver = { "test-client" },
                    allowSingleInstanceProduction = true
                )
            }
        }

        val client = createClient { followRedirects = false }
        val loginResponse = client.get("/bff/login")
        val loginCookies = loginResponse.headers.getAll(HttpHeaders.SetCookie)
            .orEmpty()
            .joinToString("; ") { it.substringBefore(';') }
        coroutineScope {
            val callback = async {
                client.get("/signin-oidc?code=code&state=${state.get()}") {
                    header(HttpHeaders.Cookie, loginCookies)
                }
            }
            exchangeStarted.await()
            val logout = client.post("/bff/logout") {
                header(HttpHeaders.Cookie, loginCookies)
            }
            assertEquals(HttpStatusCode.Found, logout.status)

            releaseExchange.complete(Unit)
            val rejectedCallback = callback.await()
            assertEquals(HttpStatusCode.BadRequest, rejectedCallback.status)
            assertNull(
                rejectedCallback.headers.getAll(HttpHeaders.SetCookie)
                    ?.firstOrNull { it.startsWith("__Host-kbff_session=") }
            )
        }
    }

    private fun productionConfiguration() = KbffConfiguration().apply {
        environment(isProduction = true)
        oidc {
            authority = "https://idp.example.com"
            clientId = "test-client"
            clientSecret = "test-secret"
            redirectUri = "https://app.example.com/signin-oidc"
        }
    }

    private fun Application.installProductionSessions(storage: InMemoryKbffSessionStorage) {
        install(Sessions) {
            cookie<KbffSession>("__Host-kbff_session", storage) {
                cookie.path = "/"
                cookie.httpOnly = true
                cookie.secure = true
                cookie.maxAgeInSeconds = null
                cookie.extensions["SameSite"] = "Lax"
            }
        }
    }
}
