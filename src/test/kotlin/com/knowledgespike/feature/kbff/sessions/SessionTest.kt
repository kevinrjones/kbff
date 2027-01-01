package com.knowledgespike.feature.kbff.sessions

import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.repository.KbffLoginCoordinator
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.presentation.route.LoginBindingCoordinator
import com.knowledgespike.feature.kbff.presentation.route.kbffAuthRoutes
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
import io.mockk.mockk
import kotlinx.serialization.Serializable
import kotlin.test.*

class SessionTest {

    @Serializable
    data class OtherSession(val cartId: String)

    @Test
    fun testSessionCookieAttributes() = testApplication {
        application {
            install(Sessions) {
                cookie<KbffSession>("kbff_session", InMemoryKbffSessionStorage()) {
                    cookie.path = "/"
                    cookie.httpOnly = true
                    cookie.secure = true
                    cookie.extensions["SameSite"] = "Lax"
                }
            }
            routing {
                get("/set-session") {
                    call.sessions.set(KbffSession("test-id", claims = listOf(KbffClaim("user", "admin"))))
                    call.respond(HttpStatusCode.OK)
                }
                get("/get-session") {
                    val session = call.sessions.get<KbffSession>()
                    val user = session?.claims?.find { it.type == "user" }?.value
                    call.respond(user ?: "none")
                }
            }
        }

        val client = createClient { }

        val response = client.get("/set-session")
        assertEquals(HttpStatusCode.OK, response.status)

        val setCookie = response.headers[HttpHeaders.SetCookie]
        assertNotNull(setCookie)
        assertTrue(setCookie.contains("HttpOnly"))
        assertTrue(setCookie.contains("Secure"))
        assertTrue(setCookie.contains("SameSite=Lax"))

        val response2 = client.get("/get-session") {
            header(HttpHeaders.Cookie, setCookie.substringBefore(";"))
        }
        assertEquals("admin", response2.bodyAsText())
    }

    @Test
    fun `multiple server-side session cookies never cross-contaminate transport IDs across OtherSession and KbffSession`() = testApplication {
        val otherStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false)
        val kbffStorage = InMemoryKbffSessionStorage()
        val config = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = "https://auth.example.com"
                clientId = "client"
                clientSecret = "secret"
                redirectUri = "http://localhost:8080/signin-oidc"
            }
            security { enableCsrf = false }
        }

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<OtherSession>("OTHER_SESSION", otherStorage)
                cookie<KbffSession>("KBFF_SESSION", kbffStorage)
            }
            routing {
                kbffAuthRoutes(mockk<OidcService>(relaxed = true), config, sessionStorage = kbffStorage)
                get("/seed-other") {
                    call.sessions.set(OtherSession(cartId = "cart-1"))
                    call.respondText("ok")
                }
                get("/seed-kbff-with-other") {
                    val other = call.sessions.get<OtherSession>()
                    val now = System.currentTimeMillis()
                    call.sessions.set(
                        KbffSession(
                            sessionId = "kbff-sid-1",
                            accessToken = "at-1",
                            csrfToken = "csrf-1",
                            expiresAt = now + 60_000,
                            createdAt = now,
                            lastAccessedAt = now,
                            claims = listOf(KbffClaim("sub", "user-1"))
                        )
                    )
                    call.respondText("other=${other?.cartId}")
                }
                get("/mutate-both") {
                    val other = call.sessions.get<OtherSession>()!!
                    val kbff = call.sessions.get<KbffSession>()!!
                    call.sessions.set(other.copy(cartId = "cart-2"))
                    call.sessions.set(kbff.copy(claims = kbff.claims + KbffClaim("name", "Updated")))
                    call.respondText("mutated")
                }
                get("/read-both") {
                    val other = call.sessions.get<OtherSession>()
                    val kbff = call.sessions.get<KbffSession>()
                    call.respondText("cart=${other?.cartId};sub=${kbff?.claims?.find { it.type == "sub" }?.value};name=${kbff?.claims?.find { it.type == "name" }?.value}")
                }
            }
        }

        val otherCookie = client.get("/seed-other").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val otherTransportId = otherCookie.substringAfter("=")

        val seedKbffRes = client.get("/seed-kbff-with-other") {
            header(HttpHeaders.Cookie, otherCookie)
        }
        assertEquals("other=cart-1", seedKbffRes.bodyAsText())
        val kbffCookie = seedKbffRes.headers.getAll(HttpHeaders.SetCookie).orEmpty()
            .first { it.startsWith("KBFF_SESSION=") }
            .substringBefore(";")
        val kbffTransportId = kbffCookie.substringAfter("=")

        // Transport IDs must be strictly distinct and stored only in their respective SessionStorage
        assertNotEquals(otherTransportId, kbffTransportId)
        assertTrue(otherStorage.readSession(kbffTransportId).isLeft())
        assertTrue(kbffStorage.readSession(otherTransportId).isLeft())

        val mutateRes = client.get("/mutate-both") {
            header(HttpHeaders.Cookie, "$otherCookie; $kbffCookie")
        }
        assertEquals(HttpStatusCode.OK, mutateRes.status)

        val readBothRes = client.get("/read-both") {
            header(HttpHeaders.Cookie, "$otherCookie; $kbffCookie")
        }
        assertEquals("cart=cart-2;sub=user-1;name=Updated", readBothRes.bodyAsText())
        assertTrue(otherStorage.readSession(kbffTransportId).isLeft())
        assertTrue(kbffStorage.readSession(otherTransportId).isLeft())
    }

    @Test
    fun `production cookie validation rejects maxAgeInSeconds exceeding absolute session timeout and accepts bounded or session-scoped cookies`() {
        val prodConfig = KbffConfiguration().apply {
            environment(isProduction = true)
            oidc {
                authority = "https://auth.example.com"
                clientId = "client"
                clientSecret = "secret"
                redirectUri = "https://app.example.com/signin-oidc"
            }
        }
        val storage = InMemoryKbffSessionStorage()

        // Default 7-day maxAgeInSeconds (604800s > 28800s) is rejected in production
        assertFailsWith<IllegalStateException> {
            testApplication {
                application {
                    install(Sessions) {
                        cookie<KbffSession>("__Host-KBFF_SESSION", storage) {
                            cookie.path = "/"
                            cookie.httpOnly = true
                            cookie.secure = true
                            cookie.extensions["SameSite"] = "Lax"
                        }
                    }
                    routing {
                        kbffAuthRoutes(
                            mockk<OidcService>(relaxed = true),
                            prodConfig,
                            sessionStorage = storage,
                            loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                            loginClientKeyResolver = { "test-client" },
                            loginCoordinator = testSharedLoginCoordinator()
                        )
                    }
                }
                startApplication()
            }
        }

        // Session-scoped (maxAgeInSeconds = null or 0) and 8-hour bounded (28800s) cookies succeed
        listOf<Long?>(null, 0L, KbffSession.ABSOLUTE_TIMEOUT_MILLIS / 1_000L).forEach { validMaxAge ->
            val okStorage = InMemoryKbffSessionStorage()
            testApplication {
                application {
                    install(Sessions) {
                        cookie<KbffSession>("__Host-KBFF_SESSION", okStorage) {
                            cookie.path = "/"
                            cookie.httpOnly = true
                            cookie.secure = true
                            cookie.maxAgeInSeconds = validMaxAge
                            cookie.extensions["SameSite"] = "Lax"
                        }
                    }
                    routing {
                        kbffAuthRoutes(
                            mockk<OidcService>(relaxed = true),
                            prodConfig,
                            sessionStorage = okStorage,
                            loginTransactionStorage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false),
                            loginClientKeyResolver = { "test-client" },
                            loginCoordinator = testSharedLoginCoordinator()
                        )
                    }
                }
                startApplication()
            }
        }
    }
}

private fun testSharedLoginCoordinator(): KbffLoginCoordinator =
    object : KbffLoginCoordinator by LoginBindingCoordinator() {
        override val supportsDistributedCoordination: Boolean = true
    }
