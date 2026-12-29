package com.knowledgespike.feature.kbff.presentation.auth

import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.SecurityConfiguration
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.server.testing.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KbffOidcAuthenticationProviderTest {
    @Test
    fun `principal diagnostic redacts sensitive values`() {
        val sensitive = listOf(
            "sentinel-principal-session-id", "sentinel-principal-name", "sentinel-principal-claim-type",
            "sentinel-principal-claim-value", "sentinel-principal-claim-value-type",
            "sentinel-principal-access-token", "sentinel-principal-id-token"
        )
        val principal = KbffUserPrincipal(
            sessionId = sensitive[0], name = sensitive[1],
            claims = listOf(KbffClaim(sensitive[2], sensitive[3], sensitive[4])),
            accessToken = sensitive[5], idToken = sensitive[6]
        )
        val diagnostic = principal.toString()
        sensitive.forEach { assertFalse(diagnostic.contains(it), "Diagnostic exposed $it") }
        assertEquals("KbffUserPrincipal(claimsCount=1)", diagnostic)
        assertEquals(
            "KbffUserPrincipal(claimsCount=0)",
            KbffUserPrincipal("sentinel-session-id", "sentinel-name", emptyList(), null, null).toString()
        )
    }

    @Test
    fun `returns unauthorized when session is missing`() = testApplication {
        application {
            install(Authentication) {
                kbffOidc("kbff") {
                    redirectToLogin(loginPath = "/bff/login", callbackPath = "/signin-oidc")
                }
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION")
            }
            routing {
                authenticate("kbff") {
                    get("/user") {
                        val principal = call.principal<KbffUserPrincipal>()
                        call.respond(principal?.name ?: "missing")
                    }
                }
            }
        }

        val client = createClient {
            followRedirects = false
        }
        val response = client.get("/user")

        assertEquals(HttpStatusCode.Found, response.status)
        val location = response.headers[HttpHeaders.Location]
        assertTrue(location != null)
        assertTrue(location.contains("/bff/login?"))
        assertTrue(location.contains("returnUrl="))
        assertTrue(location.contains("%2Fuser"))
    }

    @Test
    fun `redirect includes original query parameters`() = testApplication {
        application {
            install(Authentication) {
                kbffOidc("kbff") {
                    redirectToLogin(loginPath = "/bff/login", callbackPath = "/signin-oidc")
                }
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION")
            }
            routing {
                authenticate("kbff") {
                    get("/user") {
                        call.respond("ok")
                    }
                }
            }
        }

        val client = createClient {
            followRedirects = false
        }
        val response = client.get("/user?tab=claims")
        assertEquals(HttpStatusCode.Found, response.status)
        val location = response.headers[HttpHeaders.Location]
        assertTrue(location != null)
        assertTrue(location.contains("%2Fuser%3Ftab%3Dclaims"))
    }

    @Test
    fun `redirect includes non-standard port from request host`() = testApplication {
        application {
            install(Authentication) {
                kbffOidc("kbff") {
                    redirectToLogin(loginPath = "/bff/login", callbackPath = "/signin-oidc")
                }
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION")
            }
            routing {
                authenticate("kbff") {
                    get("/user") {
                        call.respond("ok")
                    }
                }
            }
        }

        val client = createClient {
            followRedirects = false
        }
        val response = client.get("/user") {
            header(HttpHeaders.Host, "localhost:44410")
        }

        assertEquals(HttpStatusCode.Found, response.status)
        val location = response.headers[HttpHeaders.Location]
        assertTrue(location != null)
        assertTrue(location.contains("returnUrl=%2Fuser"))
    }

    @Test
    fun `redirect does not reflect untrusted Host port into absolute login path`() = testApplication {
        application {
            install(Authentication) {
                kbffOidc("kbff") {
                    redirectToLogin(loginPath = "http://localhost/bff/login", callbackPath = "/signin-oidc")
                }
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION")
            }
            routing {
                authenticate("kbff") {
                    get("/user") {
                        call.respond("ok")
                    }
                }
            }
        }

        val client = createClient {
            followRedirects = false
        }
        val response = client.get("/user") {
            header(HttpHeaders.Host, "localhost:44410")
        }

        assertEquals(HttpStatusCode.Found, response.status)
        val location = response.headers[HttpHeaders.Location]
        assertEquals(
            "http://localhost/bff/login?returnUrl=%2Fuser",
            location
        )
    }
    
    @Test
    fun `redirect stays relative and ignores forged Host header for relative login path`() = testApplication {
        application {
            install(Authentication) {
                kbffOidc("kbff") {
                    redirectToLogin(loginPath = "/bff/login", callbackPath = "/signin-oidc")
                }
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION")
            }
            routing {
                authenticate("kbff") {
                    get("/user") {
                        call.respond("ok")
                    }
                }
            }
        }

        val client = createClient {
            followRedirects = false
        }
        val response = client.get("/user") {
            header(HttpHeaders.Host, "evil.example.com:44410")
        }

        assertEquals(HttpStatusCode.Found, response.status)
        val location = response.headers[HttpHeaders.Location]
        assertEquals("/bff/login?returnUrl=%2Fuser", location)
    }

    @Test
    fun `returns principal when session contains access token`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "sid-1",
            accessToken = "access-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now,
            claims = listOf(
                KbffClaim("name", "Jane Doe"),
                KbffClaim("email", "jane@example.com")
            )
        )
        val storage = InMemoryKbffSessionStorage()

        application {
            install(Authentication) {
                kbffOidc("kbff")
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    get("/user") {
                        val principal = call.principal<KbffUserPrincipal>()
                        val email = principal?.claims?.find { it.type == "email" }?.value
                        call.respond("${principal?.name}:$email")
                    }
                }
            }
        }

        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.OK, response.status)
        assertTrue(response.bodyAsText().contains("Jane Doe:jane@example.com"))
    }

    @Test
    fun `authenticated host mutation requires session bound csrf token`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "csrf-session",
            accessToken = "access-token",
            csrfToken = "expected-csrf",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        val storage = InMemoryKbffSessionStorage()
        var mutations = 0
        application {
            install(Authentication) { kbffOidc("kbff") }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    post("/host-mutation") {
                        mutations += 1
                        call.respond("changed")
                    }
                }
            }
        }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(';')
        listOf(null, "wrong-csrf").forEach { token ->
            val response = client.post("/host-mutation") {
                header(HttpHeaders.Cookie, sessionCookie)
                if (token != null) header("X-CSRF", token)
            }
            assertEquals(HttpStatusCode.Forbidden, response.status)
        }
        val accepted = client.post("/host-mutation") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-CSRF", "expected-csrf")
        }
        assertEquals(HttpStatusCode.OK, accepted.status)
        assertEquals(1, mutations)
    }

    @Test
    fun `csrf failure cannot be bypassed by another authentication provider`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "csrf-session", accessToken = "access-token", csrfToken = "csrf",
            expiresAt = now + 60_000, createdAt = now, lastAccessedAt = now
        )
        val storage = InMemoryKbffSessionStorage()
        var mutations = 0
        val config = KbffConfiguration().apply {
            environment(isProduction = false)
            security { csrfHeaderName = "X-Custom-CSRF" }
        }
        application {
            install(Authentication) {
                kbffOidc("kbff") { security = SecurityConfiguration(csrfHeaderName = "X-Custom-CSRF") }
                basic("other") { validate { UserIdPrincipal(it.name) } }
            }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            installKbffCsrfProtection(config)
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                post("/host-direct") {
                    mutations += 1
                    call.respond("changed")
                }
                authenticate("kbff", "other") {
                    post("/host-mutation") {
                        mutations += 1
                        call.respond("changed")
                    }
                }
                authenticate("other", "kbff") {
                    post("/host-mutation-reversed") {
                        mutations += 1
                        call.respond("changed")
                    }
                }
            }
        }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(';')
        val response = client.post("/host-mutation") {
            header(HttpHeaders.Cookie, sessionCookie)
            basicAuth("user", "password")
        }
        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertEquals(0, mutations)
        val reversed = client.post("/host-mutation-reversed") {
            header(HttpHeaders.Cookie, sessionCookie)
            basicAuth("user", "password")
        }
        assertEquals(HttpStatusCode.Forbidden, reversed.status)
        assertEquals(0, mutations)
        val direct = client.post("/host-direct") {
            header(HttpHeaders.Cookie, sessionCookie)
        }
        assertEquals(HttpStatusCode.Forbidden, direct.status)
        val accepted = client.post("/host-mutation-reversed") {
            header(HttpHeaders.Cookie, sessionCookie)
            header("X-Custom-CSRF", "csrf")
            basicAuth("user", "password")
        }
        assertEquals(HttpStatusCode.OK, accepted.status)
        assertEquals(1, mutations)
    }

    @Test
    fun `expired access token cannot authenticate`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "expired-session",
            accessToken = "expired-access-token",
            expiresAt = now - 1,
            createdAt = now,
            lastAccessedAt = now
        )
        val storage = InMemoryKbffSessionStorage()

        application {
            install(Authentication) {
                kbffOidc("kbff")
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    get("/user") {
                        call.respond("authenticated")
                    }
                }
            }
        }

        val client = createClient { followRedirects = false }
        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/user") {
            header(HttpHeaders.Cookie, sessionCookie)
        }

        assertEquals(HttpStatusCode.Found, response.status)
        assertTrue(response.headers[HttpHeaders.Location].orEmpty().contains("/bff/login"))
    }

    @Test
    fun `idle absolute and missing token expiry sessions cannot authenticate`() = testApplication {
        val now = System.currentTimeMillis()
        val sessions = mapOf(
            "idle" to KbffSession(
                sessionId = "idle-session",
                accessToken = "access-token",
                expiresAt = now + 60_000,
                createdAt = now - 1_000,
                lastAccessedAt = now - KbffSession.IDLE_TIMEOUT_MILLIS - 1
            ),
            "absolute" to KbffSession(
                sessionId = "absolute-session",
                accessToken = "access-token",
                expiresAt = now + 60_000,
                createdAt = now - KbffSession.ABSOLUTE_TIMEOUT_MILLIS - 1,
                lastAccessedAt = now - 1_000
            ),
            "missing-token-expiry" to KbffSession(
                sessionId = "missing-expiry-session",
                accessToken = "access-token",
                createdAt = now,
                lastAccessedAt = now
            )
        )
        val storage = InMemoryKbffSessionStorage()

        application {
            install(Authentication) {
                kbffOidc("kbff")
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                sessions.forEach { (name, session) ->
                    get("/seed/$name") {
                        call.sessions.set(session)
                        call.respond("ok")
                    }
                }
                authenticate("kbff") {
                    get("/user") {
                        call.respond("authenticated")
                    }
                }
            }
        }

        val client = createClient { followRedirects = false }
        sessions.keys.forEach { name ->
            val sessionCookie = client.get("/seed/$name").headers[HttpHeaders.SetCookie]!!
                .substringBefore(";")
            val response = client.get("/user") {
                header(HttpHeaders.Cookie, sessionCookie)
            }

            assertEquals(HttpStatusCode.Found, response.status, "$name-expired session must be rejected")
        }
    }

    @Test
    fun `rejects valid-looking value-based session`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "forged-session",
            accessToken = "forged-access-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )

        application {
            install(Authentication) {
                kbffOidc("kbff")
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION") {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                authenticate("kbff") {
                    get("/user") {
                        call.respond("authenticated")
                    }
                }
            }
        }

        val response = createClient { followRedirects = false }.get("/user") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.Found, response.status)
        assertTrue(response.headers[HttpHeaders.Location].orEmpty().contains("/bff/login"))
    }

    @Test
    fun `default validate strips reserved bff-prefixed claims`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "sid-bff-claims",
            accessToken = "access-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now,
            claims = listOf(
                KbffClaim("sub", "user-1"),
                KbffClaim("bff:logout_url", "https://evil.example.com/logout"),
                KbffClaim("BFF:custom", "injected")
            )
        )
        val storage = InMemoryKbffSessionStorage()
        application {
            install(Authentication) { kbffOidc("kbff") }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed-session") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    get("/user") {
                        val principal = call.principal<KbffUserPrincipal>()
                        call.respond(principal?.claims?.joinToString(",") { it.type } ?: "")
                    }
                }
            }
        }

        val sessionCookie = client.get("/seed-session").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/user") { header(HttpHeaders.Cookie, sessionCookie) }

        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals("sub", response.bodyAsText())
    }

    @Test
    fun `kbffOidc preserves valid refreshable session on standalone challenge and refreshes when auth routes are mounted`() = testApplication {
        val now = System.currentTimeMillis()
        val refreshableExpiredSession = KbffSession(
            sessionId = "sid-refreshable",
            accessToken = "expired-access",
            refreshToken = "valid-rt-1",
            csrfToken = "csrf-rt",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000,
            claims = listOf(KbffClaim("sub", "user-rt"), KbffClaim("name", "Refresh User"))
        )
        val standaloneStorage = InMemoryKbffSessionStorage()

        application {
            install(Authentication) { kbffOidc("kbff") }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", standaloneStorage) }
            routing {
                get("/seed") {
                    call.sessions.set(refreshableExpiredSession)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    get("/protected") { call.respond("ok") }
                }
            }
        }

        val noRedirectClient = createClient { followRedirects = false }
        val cookie = noRedirectClient.get("/seed").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val transportId = cookie.substringAfter("=")
        val challengeResponse = noRedirectClient.get("/protected") {
            header(HttpHeaders.Cookie, cookie)
        }
        assertEquals(HttpStatusCode.Found, challengeResponse.status)
        assertTrue(standaloneStorage.readSession(transportId).isRight(), "Standalone kbffOidc must not revoke refreshable session")
    }

    @Test
    fun `kbffOidc strips protocol claims from userInfoClaims and gives signed ID token claims precedence`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "sid-precedence",
            accessToken = "access-token",
            csrfToken = "csrf-1",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now,
            claims = listOf(
                KbffClaim("sub", "user-123"),
                KbffClaim("acr", "bronze"),
                KbffClaim("name", "Signed Alice")
            ),
            userInfoClaims = listOf(
                KbffClaim("sub", "spoofed-sub"),
                KbffClaim("acr", "mfa"),
                KbffClaim("amr", "hwk"),
                KbffClaim("auth_time", "9999999999"),
                KbffClaim("azp", "spoofed-azp"),
                KbffClaim("bff:logout_url", "/evil"),
                KbffClaim("name", "UserInfo Bob"),
                KbffClaim("roles", "user")
            )
        )
        val storage = InMemoryKbffSessionStorage()
        application {
            install(Authentication) { kbffOidc("kbff") }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    get("/claims") {
                        val principal = call.principal<KbffUserPrincipal>()!!
                        call.respond("${principal.name}::" + principal.claims.joinToString("|") { "${it.type}=${it.value}" })
                    }
                }
            }
        }

        val cookie = client.get("/seed").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val response = client.get("/claims") { header(HttpHeaders.Cookie, cookie) }
        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals(
            "Signed Alice::sub=user-123|acr=bronze|name=Signed Alice|name=UserInfo Bob|roles=user",
            response.bodyAsText()
        )
    }

    @Test
    fun `kbffOidc rejects invalid csrfHeaderName in Config security`() {
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            testApplication {
                application {
                    install(Authentication) {
                        kbffOidc("kbff") {
                            security = SecurityConfiguration(csrfHeaderName = "Invalid Header\r\n")
                        }
                    }
                }
                startApplication()
            }
        }
    }

    @Test
    fun `kbffOidc overload accepting KbffConfiguration enforces custom csrfHeaderName`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "sid-custom-csrf",
            accessToken = "access-token",
            csrfToken = "custom-csrf-secret",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now,
            claims = listOf(KbffClaim("sub", "user-1"))
        )
        val storage = InMemoryKbffSessionStorage()
        val kbffConfig = KbffConfiguration().apply {
            environment(isProduction = false)
            security {
                enableCsrf = true
                csrfHeaderName = "X-App-CSRF"
            }
        }

        application {
            install(Authentication) {
                kbffOidc("kbff", kbffConfig)
            }
            install(Sessions) { cookie<KbffSession>("KBFF_SESSION", storage) }
            routing {
                get("/seed") {
                    call.sessions.set(session)
                    call.respond("ok")
                }
                authenticate("kbff") {
                    post("/mutate") { call.respond("mutated") }
                }
            }
        }

        val cookie = client.get("/seed").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
        val wrongHeader = client.post("/mutate") {
            header(HttpHeaders.Cookie, cookie)
            header("X-CSRF", "custom-csrf-secret")
        }
        assertEquals(HttpStatusCode.Forbidden, wrongHeader.status)

        val rightHeader = client.post("/mutate") {
            header(HttpHeaders.Cookie, cookie)
            header("X-App-CSRF", "custom-csrf-secret")
        }
        assertEquals(HttpStatusCode.OK, rightHeader.status)
    }
}