package com.knowledgespike.feature.kbff.presentation.route

import arrow.core.right
import arrow.core.left
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.MetadataUnavailableError
import com.knowledgespike.feature.kbff.domain.model.ValidationError
import com.knowledgespike.feature.kbff.domain.service.OidcService
import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.server.testing.*
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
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
import strikt.assertions.isNotNull
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals

class KbffAuthRoutesTest {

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
            val config = KbffConfiguration()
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
        
        // Verify session was set
        val sessionCookie = response.headers[HttpHeaders.SetCookie]
        expectThat(sessionCookie).isNotNull().contains("KBFF_SESSION")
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
                kbffAuthRoutes(mockk(), KbffConfiguration())
            }
        }

        val response = createClient { followRedirects = false }.get("/bff/login")

        assertEquals(HttpStatusCode.InternalServerError, response.status)
    }

    @Test
    fun `test callback success`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } returns "new-csrf-token"
        val initialSession = KbffSession(
            sessionId = "sid123",
            state = "state123",
            nonce = "nonce123",
            codeVerifier = "verifier789",
            returnUrl = "/dashboard"
        )
        val updatedSession = initialSession.copy(accessToken = "access-token", idToken = "id-token")
        val storage = InMemoryKbffSessionStorage()

        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery { oidcService.getUserInfoClaims("access-token") } returns listOf<KbffClaim>(KbffClaim("given_name", "John")).right()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = KbffConfiguration()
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
                    call.sessions.set(initialSession.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("/dashboard")
    }

    @Test
    fun `callback rejects a session without nonce before token exchange`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "sid-no-nonce",
            state = "state123",
            codeVerifier = "verifier789",
            returnUrl = "/dashboard"
        )

        application {
            val config = KbffConfiguration()
            install(ContentNegotiation) {
                json()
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

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.BadRequest, response.status)
        coVerify(exactly = 0) { oidcService.exchangeCodeForTokens(any(), any(), any()) }
    }

    @Test
    fun `callback validation failure does not establish an authenticated session`() = testApplication {
        val oidcService = mockk<OidcService>()
        val storage = InMemoryKbffSessionStorage()
        val session = KbffSession(
            sessionId = "sid-invalid-token",
            state = "state123",
            nonce = "nonce123",
            codeVerifier = "verifier789",
            returnUrl = "/dashboard"
        )
        coEvery {
            oidcService.exchangeCodeForTokens("code123", "verifier789", any())
        } returns ValidationError("ID token validation failed").left()

        application {
            val config = KbffConfiguration()
            install(ContentNegotiation) {
                json()
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session.asActiveTestSession())
                    call.respondText("ok")
                }
                get("/session-probe") {
                    call.respondText(call.sessions.get<KbffSession>()?.accessToken ?: "none")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val callbackResponse = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, sessionCookie)
        }
        val probeResponse = client.get("/session-probe") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.BadRequest, callbackResponse.status)
        assertEquals("none", probeResponse.bodyAsText())
        coVerify(exactly = 1) { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) }
    }

    @Test
    fun `callback rotates server-side session identifier`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } returns "state123"
        every { oidcService.generateNonce() } returns "nonce456"
        every { oidcService.generateCodeVerifier() } returns "verifier789"
        every { oidcService.generateCodeChallenge(any()) } returns "challenge012"
        coEvery { oidcService.getAuthorizationUrl(any(), any(), any()) } returns "https://auth.com/login".right()
        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns KbffSession(
            sessionId = "domain-session-id",
            accessToken = "access-token-secret",
            idToken = "id-token-secret",
            refreshToken = "refresh-token-secret",
            claims = listOf(KbffClaim("private_claim", "private-claim-secret"))
        ).right()
        coEvery { oidcService.getUserInfoClaims("access-token-secret") } returns emptyList<KbffClaim>().right()

        val storage = InMemoryKbffSessionStorage()
        application {
            install(ContentNegotiation) {
                json()
            }
            val config = KbffConfiguration()
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    cookie.path = "/"
                    cookie.httpOnly = true
                    cookie.secure = true
                    cookie.extensions["SameSite"] = "Lax"
                }
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
                get("/session-probe") {
                    call.respondText(call.sessions.get<KbffSession>()?.accessToken ?: "none")
                }
            }
        }

        val client = createClient { followRedirects = false }
        val loginResponse = client.get("/bff/login")
        val loginCookie = loginResponse.headers[HttpHeaders.SetCookie]
            ?.substringBefore(";")
            ?: error("Login response did not set a session cookie")

        val callbackResponse = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, loginCookie)
        }
        val authenticatedCookie = callbackResponse.headers[HttpHeaders.SetCookie]
            ?.substringBefore(";")
            ?: error("Callback response did not set a session cookie")

        assertEquals(HttpStatusCode.Found, callbackResponse.status)
        assertNotEquals(loginCookie, authenticatedCookie)
        listOf("access-token-secret", "id-token-secret", "refresh-token-secret", "private-claim-secret")
            .forEach { secret ->
                assertFalse(authenticatedCookie.contains(secret), "Session cookie exposed $secret")
            }

        val authenticatedResponse = client.get("/session-probe") {
            header(HttpHeaders.Cookie, authenticatedCookie)
        }
        assertEquals("access-token-secret", authenticatedResponse.bodyAsText())

        val oldIdentifierResponse = client.get("/session-probe") {
            header(HttpHeaders.Cookie, loginCookie)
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
        every { oidcService.generateState() } returns "new-csrf-token"
        val initialSession = KbffSession(
            sessionId = "sid123",
            state = "state123",
            nonce = "nonce123",
            codeVerifier = "verifier789",
            returnUrl = "/signin-oidc"
        )
        val updatedSession = initialSession.copy(accessToken = "access-token", idToken = "id-token")
        val storage = InMemoryKbffSessionStorage()

        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery { oidcService.getUserInfoClaims("access-token") } returns emptyList<KbffClaim>().right()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = KbffConfiguration()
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
                    call.sessions.set(initialSession.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Found)
        expectThat(response.headers[HttpHeaders.Location]).isEqualTo("/")
    }

    @Test
    fun `test callback success should redirect to fallback for unsafe external return url`() = testApplication {
        val oidcService = mockk<OidcService>()
        every { oidcService.generateState() } returns "new-csrf-token"
        val initialSession = KbffSession(
            sessionId = "sid123",
            state = "state123",
            nonce = "nonce123",
            codeVerifier = "verifier789",
            returnUrl = "https://evil.example/phish"
        )
        val updatedSession = initialSession.copy(accessToken = "access-token", idToken = "id-token")
        val storage = InMemoryKbffSessionStorage()

        coEvery { oidcService.exchangeCodeForTokens("code123", "verifier789", any()) } returns updatedSession.right()
        coEvery { oidcService.getUserInfoClaims("access-token") } returns emptyList<KbffClaim>().right()

        application {
            install(ContentNegotiation) {
                json()
            }
            val config = KbffConfiguration()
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
                    call.sessions.set(initialSession.asActiveTestSession())
                    call.respondText("ok")
                }
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/signin-oidc?code=code123&state=state123") {
            header(HttpHeaders.Cookie, sessionCookie)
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
                KbffClaim("role", "user")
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
            val config = KbffConfiguration().apply {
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
            val config = KbffConfiguration()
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
            val config = KbffConfiguration()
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
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.BadGateway, logoutResponse.status)
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
    }

    @Test
    fun `get logout invalidates local session when provider logout setup fails`() = testApplication {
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
            val config = KbffConfiguration()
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

        assertEquals(HttpStatusCode.BadGateway, logoutResponse.status)
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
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
            val config = KbffConfiguration()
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
            header("X-CSRF", "wrong-token")
        }
        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.Forbidden, logoutResponse.status)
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
            val config = KbffConfiguration()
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
        assertEquals(HttpStatusCode.Unauthorized, userResponse.status)
    }
}

private fun KbffSession.asActiveTestSession(): KbffSession {
    val now = System.currentTimeMillis()
    return copy(
        expiresAt = expiresAt ?: now + 60_000,
        createdAt = createdAt ?: now,
        lastAccessedAt = lastAccessedAt ?: now
    )
}
