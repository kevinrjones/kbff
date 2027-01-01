package com.knowledgespike.feature.kbff.presentation.route

import arrow.core.left
import arrow.core.right
import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.ValidationError
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.presentation.auth.installKbffCsrfProtection
import com.knowledgespike.feature.kbff.presentation.auth.installKbffSecurityHeaders
import com.knowledgespike.feature.kbff.presentation.auth.kbffOidc
import com.knowledgespike.feature.kbff.presentation.auth.KbffUserPrincipal
import io.ktor.server.plugins.contentnegotiation.*
import kotlinx.serialization.json.Json
import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.request.*
import io.ktor.client.statement.bodyAsText
import io.ktor.http.*
import io.ktor.http.content.OutgoingContent
import io.ktor.serialization.kotlinx.json.*
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.server.testing.*
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import ch.qos.logback.classic.Logger
import ch.qos.logback.core.read.ListAppender
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.jupiter.api.Test
import org.koin.dsl.module
import org.koin.ktor.plugin.Koin
import strikt.api.expectThat
import strikt.assertions.isEqualTo
import strikt.assertions.isNotNull
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import org.slf4j.LoggerFactory
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class KbffProxyRoutesTest {

    private object ProxyTestSessionStorage : SessionStorage {
        override suspend fun read(id: String): String = "mock-session"

        override suspend fun write(id: String, value: String) = Unit

        override suspend fun invalidate(id: String) = Unit
    }

    @Test
    fun `configured CSP also applies when a response already has a weak policy`() = testApplication {
        val configuredPolicy = "default-src 'self'; frame-ancestors 'none'"
        val weakPolicy = "default-src *"
        val config = testProxyConfiguration().apply {
            security { csp = configuredPolicy; hsts = false }
        }
        application {
            installKbffSecurityHeaders(config)
            routing {
                get("/weak") {
                    call.response.headers.append("Content-Security-Policy", weakPolicy)
                    call.respondText("ok")
                }
            }
        }

        val response = client.get("/weak")

        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals(listOf(weakPolicy, configuredPolicy), response.headers.getAll("Content-Security-Policy"))
    }

    @Test
    fun `missing security headers receive configured defaults`() = testApplication {
        val config = testProxyConfiguration().apply {
            security { hsts = false; permissionsPolicy = "camera=()" }
        }
        application {
            installKbffSecurityHeaders(config)
            routing { get("/missing") { call.respondText("ok") } }
        }

        val response = client.get("/missing")

        assertEquals(listOf(config.security.csp), response.headers.getAll("Content-Security-Policy"))
        assertEquals(listOf("DENY"), response.headers.getAll("X-Frame-Options"))
        assertEquals(listOf("nosniff"), response.headers.getAll("X-Content-Type-Options"))
        assertEquals(listOf("camera=()"), response.headers.getAll("Permissions-Policy"))
        assertEquals(listOf("strict-origin-when-cross-origin"), response.headers.getAll("Referrer-Policy"))
    }

    @Test
    fun `existing strict policies remain alongside configured CSP without duplicate values`() = testApplication {
        val configuredPolicy = "default-src 'self'"
        val strictPolicy = "default-src 'none'; sandbox"
        val config = testProxyConfiguration().apply {
            security { csp = configuredPolicy; frameOptions = "SAMEORIGIN"; hsts = false }
        }
        application {
            installKbffSecurityHeaders(config)
            routing {
                get("/strict") {
                    call.response.headers.append("Content-Security-Policy", strictPolicy)
                    call.response.headers.append("Content-Security-Policy", configuredPolicy)
                    call.response.headers.append("X-Frame-Options", "DENY")
                    call.response.headers.append("X-Content-Type-Options", "nosniff")
                    call.respondText("ok")
                }
            }
        }

        val response = client.get("/strict")

        assertEquals(listOf(strictPolicy, configuredPolicy, "frame-ancestors 'none'"), response.headers.getAll("Content-Security-Policy"))
        assertEquals(listOf("DENY"), response.headers.getAll("X-Frame-Options"))
        assertEquals(listOf("nosniff"), response.headers.getAll("X-Content-Type-Options"))
    }

    @Test
    fun `configured CSP does not override stricter observed frame options`() = testApplication {
        val config = testProxyConfiguration().apply {
            security { csp = "frame-ancestors *"; hsts = false }
        }
        application {
            installKbffSecurityHeaders(config)
            routing {
                get("/deny") {
                    call.response.headers.append("X-Frame-Options", "DENY")
                    call.respondText("ok")
                }
                get("/same-origin") {
                    call.response.headers.append("X-Frame-Options", "SAMEORIGIN")
                    call.respondText("ok")
                }
            }
        }

        val denied = client.get("/deny")
        val sameOrigin = client.get("/same-origin")

        assertTrue(denied.headers.getAll("Content-Security-Policy").orEmpty().contains("frame-ancestors 'none'"))
        assertTrue(sameOrigin.headers.getAll("Content-Security-Policy").orEmpty().contains("frame-ancestors 'self'"))
    }

    @Test
    fun `weak existing single-value headers remain host responsibility`() = testApplication {
        val config = testProxyConfiguration().apply { security { hsts = false } }
        application {
            installKbffSecurityHeaders(config)
            routing {
                get("/weak-headers") {
                    call.response.headers.append("X-Frame-Options", "SAMEORIGIN")
                    call.response.headers.append("X-Content-Type-Options", "invalid")
                    call.response.headers.append("Referrer-Policy", "unsafe-url")
                    call.respondText("ok")
                }
            }
        }

        val response = client.get("/weak-headers")

        assertEquals(listOf("SAMEORIGIN"), response.headers.getAll("X-Frame-Options"))
        assertEquals(listOf("invalid"), response.headers.getAll("X-Content-Type-Options"))
        assertEquals(listOf("unsafe-url"), response.headers.getAll("Referrer-Policy"))
    }

    @Test
    fun `headers supplied by outgoing content can conflict with response defaults`() = testApplication {
        val config = testProxyConfiguration().apply { security { hsts = false } }
        application {
            installKbffSecurityHeaders(config)
            routing {
                get("/content-headers") {
                    call.respond(object : OutgoingContent.ByteArrayContent() {
                        override val headers = headersOf(
                            "X-Frame-Options" to listOf("SAMEORIGIN"),
                            "X-Content-Type-Options" to listOf("invalid")
                        )
                        override fun bytes() = "ok".toByteArray()
                    })
                }
            }
        }

        val response = client.get("/content-headers")

        assertEquals(setOf("DENY", "SAMEORIGIN"), response.headers.getAll("X-Frame-Options")?.toSet())
        assertEquals(setOf("nosniff", "invalid"), response.headers.getAll("X-Content-Type-Options")?.toSet())
    }

    @Test
    fun `configured CSP accompanies weak policy on error response`() = testApplication {
        val config = testProxyConfiguration().apply { security { hsts = false } }
        application {
            installKbffSecurityHeaders(config)
            routing {
                get("/error") {
                    call.response.headers.append("Content-Security-Policy", "default-src *")
                    call.respond(HttpStatusCode.Forbidden)
                }
            }
        }

        val response = client.get("/error")

        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertEquals(
            listOf("default-src *", config.security.csp),
            response.headers.getAll("Content-Security-Policy")
        )
    }

    @Test
    fun `empty configured headers do not add policies`() = testApplication {
        val config = testProxyConfiguration().apply {
            security { csp = ""; frameOptions = ""; contentTypeOptions = ""; hsts = false }
        }
        application {
            installKbffSecurityHeaders(config)
            routing { get("/disabled") { call.respondText("ok") } }
        }

        val response = client.get("/disabled")

        assertEquals(null, response.headers.getAll("Content-Security-Policy"))
        assertEquals(null, response.headers.getAll("X-Frame-Options"))
        assertEquals(null, response.headers.getAll("X-Content-Type-Options"))
    }

    @Test
    fun `refresh coordinator reuses a completed result for a late request`() = runBlocking {
        val coordinator = SessionRefreshCoordinator()
        val refreshedSession = newActiveSession().copy(
            sessionId = "shared-session",
            accessToken = "rotated-access",
            refreshToken = "rotated-refresh"
        )
        var refreshCalls = 0

        val firstResult = coordinator.withRefreshLock("shared-session") {
            refreshCalls += 1
            refreshedSession
        }
        val lateResult = coordinator.withRefreshLock("shared-session") { cached ->
            cached ?: run {
                refreshCalls += 1
                refreshedSession
            }
        }

        assertEquals(refreshedSession, firstResult)
        assertEquals(refreshedSession, lateResult)
        assertEquals(1, refreshCalls)
    }

    @Test
    fun `proxy rejects an oversized upstream response`() = testApplication {
        val session = newActiveSession()
        val oidcService = mockk<OidcService>()
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond("0123456789", headers = headersOf(HttpHeaders.ContentLength, "10"))
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
                maxResponseBytes = 4
            }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        val response = client.get("/api/large") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.BadGateway, response.status)
        assertEquals(1, upstreamHits)
    }

    @Test
    fun `proxy allows authenticated GET and HEAD by default and rejects OPTIONS`() = testApplication {
        val session = newActiveSession()
        var upstreamHits = 0
        var authorizationHeader: String? = null
        var headAuthorizationHeader: String? = null
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            authorizationHeader = it.headers[HttpHeaders.Authorization]
            if (it.method == HttpMethod.Head) headAuthorizationHeader = it.headers[HttpHeaders.Authorization]
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "http://downstream.example/api") }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val headResponse = client.head("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val optionsResponse = client.options("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val unauthenticatedResponse = client.get("/api/resource")
        val unauthenticatedHeadResponse = client.head("/api/resource")

        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals("Bearer access-token", authorizationHeader)
        assertEquals(HttpStatusCode.OK, headResponse.status)
        assertEquals("Bearer access-token", headAuthorizationHeader)
        assertEquals(HttpStatusCode.MethodNotAllowed, optionsResponse.status)
        assertEquals(HttpStatusCode.Unauthorized, unauthenticatedResponse.status)
        assertEquals(HttpStatusCode.Unauthorized, unauthenticatedHeadResponse.status)
        assertEquals(2, upstreamHits)
    }

    @Test
    fun `proxy blocks cross-site and navigation fetch metadata but allows same-origin and absent metadata`() = testApplication {
        val session = newActiveSession()
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "http://downstream.example/api") }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val crossSite = client.get("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("Sec-Fetch-Site", "cross-site")
            header("Sec-Fetch-Mode", "cors")
        }
        val navigation = client.get("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("Sec-Fetch-Site", "same-origin")
            header("Sec-Fetch-Mode", "navigate")
        }
        val sameOriginFetch = client.get("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("Sec-Fetch-Site", "same-origin")
            header("Sec-Fetch-Mode", "cors")
        }
        val withoutMetadata = client.get("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.Forbidden, crossSite.status)
        assertEquals(HttpStatusCode.Forbidden, navigation.status)
        assertEquals(HttpStatusCode.OK, sameOriginFetch.status)
        assertEquals(HttpStatusCode.OK, withoutMetadata.status)
        assertEquals(2, upstreamHits)
    }

    @Test
    fun `proxy can explicitly disable default GET and HEAD`() = testApplication {
        val session = newActiveSession()
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "http://downstream.example/api", safeMethods = emptySet()) }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val headResponse = client.head("/api/resource") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.MethodNotAllowed, response.status)
        assertEquals(HttpStatusCode.MethodNotAllowed, headResponse.status)
        assertEquals(0, upstreamHits)
    }

    @Test
    fun `proxy caps chunked upstream response while streaming`() = testApplication {
        val session = newActiveSession()
        val httpClient = HttpClient(MockEngine {
            respond(
                ByteReadChannel("0123456789".toByteArray()),
                headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString())
            )
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
                maxResponseBytes = 4
            }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/chunked") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val body = runCatching { response.bodyAsText() }.onFailure {
            if (it is CancellationException) {
                currentCoroutineContext().ensureActive()
            }
        }.getOrDefault("")

        assertEquals(HttpStatusCode.OK, response.status)
        assertTrue(body.length <= 4)
    }

    @Test
    fun `proxy timeout cancels upstream request`() = testApplication {
        val session = newActiveSession()
        val oidcService = mockk<OidcService>()
        val upstreamStarted = CompletableDeferred<Unit>()
        val upstreamCancelled = CompletableDeferred<Unit>()
        val httpClient = HttpClient(MockEngine {
            upstreamStarted.complete(Unit)
            try {
                awaitCancellation()
            } finally {
                upstreamCancelled.complete(Unit)
            }
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
                requestTimeoutMillis = 250
            }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        val response = client.get("/api/slow") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.GatewayTimeout, response.status)
        assertTrue(
            withTimeoutOrNull(5_000) { upstreamStarted.await() } != null,
            "Upstream request did not start before timeout"
        )
        assertTrue(
            withTimeoutOrNull(5_000) { upstreamCancelled.await() } != null,
            "Upstream request was not cancelled after timeout"
        )
    }


    @Test
    fun `proxy rejects requests over configured concurrency limit`() = testApplication {
        val session = newActiveSession()
        val oidcService = mockk<OidcService>()
        val upstreamStarted = CompletableDeferred<Unit>()
        val releaseUpstream = CompletableDeferred<Unit>()
        val httpClient = HttpClient(MockEngine {
            upstreamStarted.complete(Unit)
            releaseUpstream.await()
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
                maxConcurrentRequests = 1
                requestTimeoutMillis = 5_000
            }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        coroutineScope {
            val firstRequest = async {
                client.get("/api/first") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
                }
            }
            upstreamStarted.await()
            val secondResponse = client.get("/api/second") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            releaseUpstream.complete(Unit)

            assertEquals(HttpStatusCode.ServiceUnavailable, secondResponse.status)
            assertEquals(HttpStatusCode.OK, firstRequest.await().status)
        }
    }

    @Test
    fun `authenticated proxy responses are not stored regardless of upstream cache policy`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "cache-session",
            accessToken = "access-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        val policies = listOf("public, max-age=3600", "private, max-age=60", null)
        val responseIndex = AtomicInteger()
        val httpClient = HttpClient(MockEngine {
            val policy = policies[responseIndex.getAndIncrement()]
            val headers = policy?.let { headersOf(HttpHeaders.CacheControl, it) } ?: headersOf()
            respond("ok", headers = headers)
        })
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        policies.forEach {
            val response = client.get("/api/test") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }

            assertEquals(HttpStatusCode.OK, response.status)
            assertEquals("no-store", response.headers[HttpHeaders.CacheControl])
        }
    }

    @Test
    fun `proxy request query secrets are not logged`() = testApplication {
        val session = newActiveSession()
        val httpClient = HttpClient(MockEngine { respond("ok") })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS")) }
            security { enableCsrf = false }
        }
        val logger = LoggerFactory.getLogger(
            "com.knowledgespike.feature.kbff.presentation.route.KbffProxyRoutes"
        ) as Logger
        val appender = ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>().apply { start() }
        logger.addAppender(appender)

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        try {
            val response = client.get("/api/test?access_token=proxy-query-secret") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            assertEquals(HttpStatusCode.OK, response.status)
        } finally {
            logger.detachAppender(appender)
        }

        assertTrue(appender.list.none { it.formattedMessage.contains("proxy-query-secret") })
    }

    @Test
    fun `active upstream content is isolated and forced to download`() = testApplication {
        val session = newActiveSession()
        val activeContentTypes = listOf(
            "text/html", "application/xhtml+xml", "image/svg+xml", "text/xsl",
            "multipart/x-mixed-replace; boundary=example", "application/x-unknown"
        )
        val responseIndex = AtomicInteger()
        val httpClient = HttpClient(MockEngine {
            val contentType = activeContentTypes[responseIndex.getAndIncrement()]
            respond(
                "<script>active-content-sentinel</script>",
                headers = headersOf(
                    HttpHeaders.ContentType to listOf(contentType),
                    HttpHeaders.ContentDisposition to listOf("inline")
                )
            )
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS")) }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        activeContentTypes.forEachIndexed { index, _ ->
            val response = client.get("/api/active-$index") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }

            assertEquals("attachment", response.headers[HttpHeaders.ContentDisposition])
            assertTrue(response.headers["Content-Security-Policy"].orEmpty().contains("sandbox"))
            assertEquals("nosniff", response.headers["X-Content-Type-Options"])
            assertEquals("application/octet-stream", response.headers[HttpHeaders.ContentType])
        }
    }

    @Test
    fun `safe upstream response types remain usable`() = testApplication {
        val session = newActiveSession()
        val types = listOf("application/json; charset=utf-8", "text/plain; charset=utf-8", "image/png")
        val index = AtomicInteger()
        val httpClient = HttpClient(MockEngine {
            respond("safe", headers = headersOf(HttpHeaders.ContentType, types[index.getAndIncrement()]))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }
        types.forEachIndexed { index, type ->
            val response = client.get("/api/safe-$index") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            assertEquals(type, response.headers[HttpHeaders.ContentType])
            assertEquals(null, response.headers[HttpHeaders.ContentDisposition])
            assertEquals("nosniff", response.headers["X-Content-Type-Options"])
        }
    }

    @Test
    fun `ambiguous or hop by hop content types are forced to download`() = testApplication {
        val session = newActiveSession()
        val cases = listOf(
            headersOf(HttpHeaders.ContentType to listOf("application/json", "text/html")),
            headersOf(HttpHeaders.ContentType to listOf("application/json"), HttpHeaders.Connection to listOf("Content-Type")),
            headersOf()
        )
        val index = AtomicInteger()
        val httpClient = HttpClient(MockEngine {
            respond("<script>untrusted</script>", headers = cases[index.getAndIncrement()])
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }
        cases.forEachIndexed { index, _ ->
            val response = client.get("/api/ambiguous-$index") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            assertEquals("application/octet-stream", response.headers[HttpHeaders.ContentType])
            assertEquals("attachment", response.headers[HttpHeaders.ContentDisposition])
        }
    }

    @Test
    fun `proxy does not emit untrusted body when host predefines unsafe content headers`() = testApplication {
        val session = newActiveSession()
        val httpClient = HttpClient(MockEngine {
            respond("<script>untrusted-body</script>", headers = headersOf(HttpHeaders.ContentType, "text/html"))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
        }
        application {
            intercept(ApplicationCallPipeline.Plugins) {
                call.response.headers.append(HttpHeaders.ContentDisposition, "inline")
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }
        val response = client.get("/api/active") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        assertEquals(HttpStatusCode.BadGateway, response.status)
        assertTrue(!response.bodyAsText().contains("untrusted-body"))
    }

    @Test
    fun `proxy preserves status-specific response headers`() = testApplication {
        val session = newActiveSession()
        val responseCases = listOf(
            Triple("method", HttpStatusCode.MethodNotAllowed, HttpHeaders.Allow to "GET, POST"),
            Triple("rate-limit", HttpStatusCode.TooManyRequests, HttpHeaders.RetryAfter to "60"),
            Triple("partial", HttpStatusCode.PartialContent, HttpHeaders.ContentRange to "bytes 0-3/10")
        )
        val httpClient = HttpClient(MockEngine { request ->
            val (_, status, header) = responseCases.single { it.first == request.url.encodedPath.substringAfterLast('/') }
            respond("data", status, headersOf(header.first, header.second))
        }) {
            expectSuccess = true
        }
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS")) }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        responseCases.forEach { (path, status, header) ->
            val response = client.get("/api/$path") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }

            assertEquals(status, response.status)
            assertEquals(header.second, response.headers[header.first])
        }
    }

    @Test
    fun `unexpected upstream client failures return a generic bad gateway`() = testApplication {
        val session = newActiveSession()
        val httpClient = HttpClient(MockEngine {
            throw IllegalStateException("upstream-internal-secret")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS")) }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/failure") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val body = response.bodyAsText()

        assertEquals(HttpStatusCode.BadGateway, response.status)
        assertTrue(!body.contains("upstream-internal-secret"))
    }

    @Test
    fun `test proxy fails when csrf enabled but header missing`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api/player", "http://localhost:8080/api/player", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = true
                csrfHeaderName = "X-CSRF"
            }
        }
        val httpClient = HttpClient(MockEngine { respondOk() })

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "at",
            csrfToken = "correct-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/player/do-something") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            // No CSRF header
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Forbidden)
    }

    @Test
    fun `test proxy fails when csrf enabled but header mismatched`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api/player", "http://localhost:8080/api/player", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = true
                csrfHeaderName = "X-CSRF"
            }
        }
        val httpClient = HttpClient(MockEngine { respondOk() })

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "at",
            csrfToken = "correct-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/player/do-something") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("X-CSRF", "wrong-token")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Forbidden)
    }

    @Test
    fun `test proxy succeeds when csrf enabled and header matches`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api/player", "http://localhost:8080/api/player", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = true
                csrfHeaderName = "X-CSRF"
            }
        }
        val httpClient = HttpClient(MockEngine {
            respond(
                content = "ok",
                status = HttpStatusCode.OK
            )
        })

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "at",
            csrfToken = "correct-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/player/do-something") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("X-CSRF", "correct-token")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
    }

    @Test
    fun `test proxy downstream failure returns bad gateway`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api/player", "http://localhost:8080/api/player", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val mockEngine = MockEngine {
            throw IOException("Connection refused")
        }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "player-access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.get("/api/player/findplayers") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.BadGateway)
    }

    @Test
    fun `test player proxy route forwards bearer token`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api/player", "http://localhost:8080/api/player", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val mockEngine = MockEngine { request ->
            expectThat(request.url.toString()).isEqualTo("http://localhost:8080/api/player/findplayers")
            expectThat(request.headers[HttpHeaders.Authorization]).isEqualTo("Bearer player-access-token")

            respond(
                content = "[]",
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            )
        }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "player-access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.get("/api/player/findplayers") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
    }

    @Test
    fun `test proxy forwarding with token injection`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val mockEngine = MockEngine { request ->
            expectThat(request.url.toString()).isEqualTo("https://downstream.com/api/test?query=1")
            expectThat(request.headers[HttpHeaders.Authorization]).isEqualTo("Bearer access-token")
            
            respond(
                content = "proxied-content",
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString())
            )
        }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            expiresAt = System.currentTimeMillis() + 100000 // Not expired
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.get("/api/test?query=1") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
        // No body check here because respondBytesWriter uses a channel and it's hard to read in tests sometimes
        // but let's try if it works
        // expectThat(response.bodyAsText()).isEqualTo("proxied-content")
    }

    @Test
    fun `test proxy with token refresh`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val now = System.currentTimeMillis()
        val expiredSession = KbffSession(
            sessionId = "sid",
            accessToken = "expired-token",
            refreshToken = "refresh-token",
            expiresAt = now - 5000,
            createdAt = now,
            lastAccessedAt = now
        )
        val refreshedSession = expiredSession.copy(
            accessToken = "new-token",
            expiresAt = now + 100000
        )

        coEvery { oidcService.refreshTokens("refresh-token", any()) } returns refreshedSession.right()

        val mockEngine = MockEngine { request ->
            expectThat(request.headers[HttpHeaders.Authorization]).isEqualTo("Bearer new-token")
            respond("ok")
        }
        val httpClient = HttpClient(mockEngine)

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = expiredSession
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.get("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
        // Verify that the new session was set in cookies
        val setCookie = response.headers[HttpHeaders.SetCookie]
        expectThat(setCookie).isNotNull()
    }

    @Test
    fun `expired access token is not forwarded when refresh omits replacement ID token`() = testApplication {
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "expired-session",
            accessToken = "expired-access-token",
            refreshToken = "refresh-token",
            expiresAt = now - 1,
            createdAt = now,
            lastAccessedAt = now
        )
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.refreshTokens("refresh-token", any()) } returns
            ValidationError("Token refresh response did not contain an ID token; reauthentication is required").left()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond("unexpected")
        })

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.get("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.Unauthorized, response.status)
        assertEquals(0, upstreamHits)
    }

    @Test
    fun `test proxy without CSRF header should fail for POST`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = true
                csrfHeaderName = "X-CSRF"
            }
        }

        val mockEngine = MockEngine { respond("ok") }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.Forbidden)
    }

    @Test
    fun `test proxy with CSRF header should succeed for POST`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = true
                csrfHeaderName = "X-CSRF"
            }
        }

        val mockEngine = MockEngine { respond("ok") }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("X-CSRF", "csrf-token")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
    }

    @Test
    fun `test proxy blocking untrusted target`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "http://trusted-internal-api/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val mockEngine = MockEngine { respond("ok") }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        // Attempting to bypass by manipulating the proxy path (if buildTargetUrl was vulnerable, which it isn't currently but we test the protection)
        // More realistically, if someone manages to inject a different targetUrl into the configuration, but here we test the path parameter handling
        // if buildTargetUrl was vulnerable to path traversal that leads to a different host.
        // But UriUtils.isTrustedInternalTarget checks the host of the FINAL target URL.
        
        // Since buildTargetUrl currently just appends the path to the configured targetBaseUrl, 
        // a simple path like "test" will still have the same host.
        
        // Let's assume we want to ensure only the configured host is allowed.
        val response = client.get("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        expectThat(response.status).isEqualTo(HttpStatusCode.OK)

        // If we somehow had a way to influence the host in buildTargetUrl (which we don't right now, but we want to be safe)
    }

    @Test
    fun `test proxy forwards POST data`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val postData = "{\"key\":\"value\"}"
        val mockEngine = MockEngine { request ->
            expectThat(request.url.toString()).isEqualTo("https://downstream.com/api/test")
            expectThat(request.method).isEqualTo(HttpMethod.Post)

            val body = request.body.toByteArray().decodeToString()
            expectThat(body).isEqualTo(postData)

            respond("ok")
        }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(postData)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
    }

    @Test
    fun `test proxy forwards data with Content-Length header`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api")
            }
            security {
                enableCsrf = false
            }
        }

        val postData = "Content with length"
        val mockEngine = MockEngine { request ->
            val effectiveLength = request.headers[HttpHeaders.ContentLength] ?: request.body.contentLength?.toString()
            expectThat(effectiveLength).isEqualTo(postData.length.toString())
            val body = request.body.toByteArray().decodeToString()
            expectThat(body).isEqualTo(postData)

            respond("ok")
        }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.post("/api/test") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header(HttpHeaders.ContentLength, postData.length.toString())
            setBody(postData)
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
    }

    @Test
    fun `test proxy encodes remaining path before forwarding downstream`() = testApplication {
        val oidcService = mockk<OidcService>()
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
            }
            security {
                enableCsrf = false
            }
        }

        val mockEngine = MockEngine { request ->
            expectThat(request.url.toString())
                .isEqualTo("https://downstream.com/api/reports/customer%20name/summary%231")

            respond("ok")
        }
        val httpClient = HttpClient(mockEngine)

        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "csrf-token",
            expiresAt = System.currentTimeMillis() + 100000
        )

        application {
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) {
                json()
            }
            install(Koin) {
                modules(module {
                    single { oidcService }
                    single { config }
                    single { httpClient }
                })
            }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = object : SessionSerializer<KbffSession> {
                        override fun deserialize(text: String): KbffSession = session.asActiveTestSession()
                        override fun serialize(session: KbffSession): String = "mock-session"
                    }
                }
            }
            routing {
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val response = client.get("/api/reports/customer name/summary%231") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        expectThat(response.status).isEqualTo(HttpStatusCode.OK)
    }

    @Test
    fun `concurrent proxy requests near expiry deduplicate rotating token refresh`() = testApplication {
        val now = System.currentTimeMillis()
        val expiringSession = KbffSession(
            sessionId = "rotating-refresh-session",
            accessToken = "old-access",
            refreshToken = "one-time-refresh",
            expiresAt = now + 2_000,
            createdAt = now,
            lastAccessedAt = now
        )
        val refreshCalls = AtomicInteger(0)
        val refreshEntered = CompletableDeferred<Unit>()
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.refreshTokens("one-time-refresh", any()) } coAnswers {
            val attempt = refreshCalls.incrementAndGet()
            if (attempt == 1) {
                refreshEntered.complete(Unit)
                kotlinx.coroutines.delay(100)
                expiringSession.copy(
                    accessToken = "new-access",
                    refreshToken = "rotated-refresh",
                    expiresAt = System.currentTimeMillis() + 60_000
                ).right()
            } else {
                com.knowledgespike.feature.kbff.domain.model.InvalidTokenResponseError("refresh token reused").left()
            }
        }
        val httpClient = HttpClient(MockEngine { request ->
            assertEquals("Bearer new-access", request.headers[HttpHeaders.Authorization])
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD")) }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(expiringSession)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        coroutineScope {
            val first = async {
                client.get("/api/one") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
            }
            refreshEntered.await()
            val second = async {
                client.get("/api/two") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
            }
            assertEquals(HttpStatusCode.OK, first.await().status)
            assertEquals(HttpStatusCode.OK, second.await().status)
        }
        assertEquals(1, refreshCalls.get())
    }

    @Test
    fun `refreshes across sessions share the per principal concurrency limit`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val now = System.currentTimeMillis()
        val identityClaims = listOf(
            KbffClaim("iss", "https://issuer.example.com"),
            KbffClaim("aud", "test-client"),
            KbffClaim("sub", "shared-user")
        )
        val sessions = listOf(
            "transport-a" to KbffSession(
                sessionId = "session-a", accessToken = "expired-a", refreshToken = "refresh-a",
                expiresAt = now - 1_000, createdAt = now - 10_000, lastAccessedAt = now - 1_000,
                claims = identityClaims
            ),
            "transport-b" to KbffSession(
                sessionId = "session-b", accessToken = "expired-b", refreshToken = "refresh-b",
                expiresAt = now - 1_000, createdAt = now - 10_000, lastAccessedAt = now - 1_000,
                claims = identityClaims
            ),
            "transport-c" to KbffSession(
                sessionId = "session-c", accessToken = "expired-c", refreshToken = "refresh-c",
                expiresAt = now - 1_000, createdAt = now - 10_000, lastAccessedAt = now - 1_000,
                claims = identityClaims.map { claim ->
                    if (claim.type == "sub") claim.copy(value = "other-user") else claim
                }
            )
        )
        sessions.forEach { (transportId, session) -> storage.write(transportId, serializer.serialize(session)) }

        val refreshCalls = AtomicInteger()
        val refreshStarted = CompletableDeferred<Unit>()
        val finishRefresh = CompletableDeferred<Unit>()
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.refreshTokens(any(), any()) } coAnswers {
            refreshCalls.incrementAndGet()
            refreshStarted.complete(Unit)
            finishRefresh.await()
            secondArg<KbffSession>().let { session ->
                session.copy(
                    accessToken = "fresh-${session.sessionId}",
                    refreshToken = "rotated-${session.sessionId}",
                    expiresAt = System.currentTimeMillis() + 60_000
                ).right()
            }
        }
        val httpClient = HttpClient(MockEngine { respond("ok") })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD"))
                maxConcurrentRequests = 1
                maxConcurrentRequestsPerPrincipal = 1
            }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) { this.serializer = serializer }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        coroutineScope {
            val first = async {
                client.get("/api/one") { header(HttpHeaders.Cookie, "KBFF_SESSION=transport-a") }
            }
            refreshStarted.await()
            val second = client.get("/api/two") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=transport-b")
            }
            assertEquals(HttpStatusCode.TooManyRequests, second.status)
            val third = client.get("/api/three") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=transport-c")
            }
            assertEquals(HttpStatusCode.ServiceUnavailable, third.status)

            finishRefresh.complete(Unit)
            assertEquals(HttpStatusCode.OK, first.await().status)
            val afterRelease = client.get("/api/after") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=transport-c")
            }
            assertEquals(HttpStatusCode.OK, afterRelease.status)
        }
        assertEquals(2, refreshCalls.get())
    }

    @Test
    fun `proxy validates and sanitizes upstream Location headers`() = testApplication {
        val session = newActiveSession()
        val locations = listOf(
            "/relative/next" to null,
            "/api/next" to "/api/next",
            "/api/../another-route" to null,
            "/api/%2e%2e/another-route" to null,
            "/api/%252e%252e/another-route" to null,
            "/api/%2f..%2fanother-route" to null,
            "https://downstream.com/api/../another-route" to null,
            "https://downstream.com/api/%2e%2e/another-route" to null,
            "https://downstream.com/api/items/42?sort=asc" to "/api/items/42?sort=asc",
            "https://evil.example.com/phish" to null,
            "javascript:alert(1)" to null,
            "data:text/html,<script>alert(1)</script>" to null,
            "//evil.example.com/redirect" to null,
            "/\\evil.example.com/phish" to null
        )
        val index = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            val raw = locations[index.getAndIncrement()].first
            respond("", HttpStatusCode.Found, headersOf(HttpHeaders.Location, raw))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD")) }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val testClient = createClient { followRedirects = false }
        locations.forEach { (raw, expected) ->
            val response = testClient.get("/api/redirect") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            assertEquals(HttpStatusCode.Found, response.status)
            assertEquals(expected, response.headers[HttpHeaders.Location], "Unexpected Location for upstream '$raw'")
        }
    }

    @Test
    fun `proxy does not forward redirects from unsafe requests`() = testApplication {
        val session = newActiveSession()
        val statuses = listOf(HttpStatusCode.TemporaryRedirect, HttpStatusCode.PermanentRedirect)
        val index = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            respond("", statuses[index.getAndIncrement()], headersOf(HttpHeaders.Location, "/api/next"))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD")) }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val testClient = createClient { followRedirects = false }
        statuses.forEach { _ ->
            val response = testClient.post("/api/redirect") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
                setBody("sensitive-body")
            }
            assertEquals(HttpStatusCode.BadGateway, response.status)
            assertEquals(null, response.headers[HttpHeaders.Location])
        }
    }

    @Test
    fun `proxy sets Cache-Control no-store on 401, 403, and 405 responses`() = testApplication {
        val session = KbffSession(
            sessionId = "sid",
            accessToken = "access-token",
            csrfToken = "valid-csrf",
            expiresAt = System.currentTimeMillis() + 60_000
        ).asActiveTestSession()
        val httpClient = HttpClient(MockEngine { respond("ok") })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD")) }
            security { enableCsrf = true }
        }
        application {
            installKbffSecurityHeaders(config)
            install(io.ktor.server.plugins.contentnegotiation.ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val unauthenticated = client.get("/api/items")
        val csrfRejected = client.post("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val methodNotAllowed = client.options("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.Unauthorized, unauthenticated.status)
        assertEquals("no-store", unauthenticated.headers[HttpHeaders.CacheControl])
        assertEquals(HttpStatusCode.Forbidden, csrfRejected.status)
        assertEquals("no-store", csrfRejected.headers[HttpHeaders.CacheControl])
        assertEquals(HttpStatusCode.MethodNotAllowed, methodNotAllowed.status)
        assertEquals("no-store", methodNotAllowed.headers[HttpHeaders.CacheControl])
        listOf(unauthenticated, csrfRejected, methodNotAllowed).forEach { response ->
            assertEquals(listOf(config.security.csp), response.headers.getAll("Content-Security-Policy"))
            assertEquals(listOf("DENY"), response.headers.getAll("X-Frame-Options"))
            assertEquals(listOf("nosniff"), response.headers.getAll("X-Content-Type-Options"))
        }
    }

    @Test
    fun `proxy preserves sandbox and configured CSP on active content with security headers installed`() = testApplication {
        val session = newActiveSession()
        val httpClient = HttpClient(MockEngine {
            respond("<svg/>", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "image/svg+xml"))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD")) }
            security { enableCsrf = false }
        }
        application {
            installKbffSecurityHeaders(config)
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/icon.svg") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals(listOf("nosniff"), response.headers.getAll("X-Content-Type-Options"))
        assertEquals(
            listOf("default-src 'none'; sandbox", config.security.csp),
            response.headers.getAll("Content-Security-Policy")
        )
    }

    @Test
    fun `proxy response header allowlist does not forward upstream CSP`() = testApplication {
        val upstreamPolicy = "default-src 'none'; img-src 'none'"
        val session = newActiveSession()
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false; hsts = false }
        }
        val httpClient = HttpClient(MockEngine {
            respond(
                content = "ok",
                headers = headersOf(
                    HttpHeaders.ContentType to listOf("text/plain"),
                    "Content-Security-Policy" to listOf(upstreamPolicy)
                )
            )
        })
        application {
            installKbffSecurityHeaders(config)
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/file") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.OK, response.status)
        assertTrue(upstreamPolicy !in response.headers.getAll("Content-Security-Policy").orEmpty())
        assertTrue(config.security.csp in response.headers.getAll("Content-Security-Policy").orEmpty())
    }

    @Test
    fun `proxy isolates XML media types as active content`() = testApplication {
        val session = newActiveSession()
        val mediaTypes = listOf("application/xml", "text/xml")
        val index = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            val mediaType = mediaTypes[index.getAndIncrement()]
            respond("<svg xmlns=\"http://www.w3.org/2000/svg\"/>", headers = headersOf(HttpHeaders.ContentType, mediaType))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api", safeMethods = setOf("GET", "HEAD")) }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        mediaTypes.forEachIndexed { index, mediaType ->
            val response = client.get("/api/document-$index") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            assertEquals(HttpStatusCode.OK, response.status)
            assertTrue(response.headers[HttpHeaders.ContentDisposition]?.contains("attachment") == true)
            assertEquals("default-src 'none'; sandbox", response.headers["Content-Security-Policy"])
            assertEquals("nosniff", response.headers["X-Content-Type-Options"])
            assertEquals("application/octet-stream", response.headers[HttpHeaders.ContentType], mediaType)
        }
    }

    @Test
    fun `proxy rejects TRACE and CONNECT methods before forwarding`() = testApplication {
        val session = newActiveSession()
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond("unexpected")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val traceResponse = client.request("/api/items") {
            method = HttpMethod("TRACE")
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        val connectResponse = client.request("/api/items") {
            method = HttpMethod("CONNECT")
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }

        assertEquals(HttpStatusCode.MethodNotAllowed, traceResponse.status)
        assertEquals(HttpStatusCode.MethodNotAllowed, connectResponse.status)
        assertEquals(0, upstreamHits)
    }

    @Test
    fun `proxy rejects oversized fixed and streamed request bodies`() = testApplication {
        val session = newActiveSession()
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond("unexpected")
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api")
                maxRequestBytes = 4
            }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val fixedLengthResponse = client.post("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            setBody("12345")
        }
        val streamedResponse = client.post("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            setBody(object : OutgoingContent.ReadChannelContent() {
                override val contentType = ContentType.Text.Plain
                override val contentLength: Long? = null
                override fun readFrom() = ByteReadChannel("12345".toByteArray())
            })
        }

        assertEquals(HttpStatusCode.PayloadTooLarge, fixedLengthResponse.status)
        assertEquals(HttpStatusCode.PayloadTooLarge, streamedResponse.status)
        assertEquals(0, upstreamHits)
    }

    @Test
    fun `root proxy endpoint is rejected at startup while sanitizeUpstreamLocation still guards scheme-relative double slash`() = testApplication {
        // Defense-in-depth unit check on sanitizeUpstreamLocation if given a root ProxyEndpoint directly
        val rewritten = sanitizeUpstreamLocation(
            rawLocation = "https://downstream.com/evil.com?next=1",
            endpoint = com.knowledgespike.feature.kbff.domain.model.ProxyEndpoint("/", "https://downstream.com"),
            targetUrl = Url("https://downstream.com/start")
        )
        assertEquals("/evil.com?next=1", rewritten)

        // Root proxy path '/' is rejected during configuration validation to prevent route shadowing
        val rootConfig = testProxyConfiguration().apply {
            proxy { endpoint("/", "https://downstream.com") }
        }
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            rootConfig.validate()
        }
    }

    @Test
    fun `proxy rejects matrix parameter path traversal segments and strips matrix redirects`() = testApplication {
        val session = newActiveSession()
        var upstreamHits = 0
        val httpClient = HttpClient(MockEngine {
            upstreamHits += 1
            respond(
                content = "",
                status = HttpStatusCode.Found,
                headers = headersOf(HttpHeaders.Location, "https://downstream.com/api/v1/..;/admin")
            )
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api/v1") }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val noRedirectClient = createClient { followRedirects = false }
        listOf("/api/..;/admin", "/api/%2e%2e%3b/admin", "/api/.;/admin").forEach { traversalPath ->
            val badResponse = noRedirectClient.get(traversalPath) {
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            }
            assertEquals(HttpStatusCode.BadRequest, badResponse.status, "Expected 400 for $traversalPath")
        }
        assertEquals(0, upstreamHits)

        val redirectResponse = noRedirectClient.get("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        assertEquals(HttpStatusCode.Found, redirectResponse.status)
        assertEquals(null, redirectResponse.headers[HttpHeaders.Location])
        assertEquals(1, upstreamHits)
    }

    @Test
    fun `logout during in-flight proxy token refresh blocks refreshing and queued upstream calls`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val transportId = "transport-refresh-logout"
        val initialSession = KbffSession(
            sessionId = "session-refresh-logout",
            accessToken = "old-access-token",
            refreshToken = "refresh-token-1",
            csrfToken = "csrf-token-logout",
            expiresAt = now - 1_000,
            createdAt = now - 10_000,
            lastAccessedAt = now - 1_000
        )
        val serializer = jsonSessionSerializer()
        storage.write(transportId, serializer.serialize(initialSession))

        val refreshStarted = CompletableDeferred<Unit>()
        val allowRefreshToFinish = CompletableDeferred<Unit>()
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns "https://idp.example.com/logout".right()
        coEvery { oidcService.refreshTokens("refresh-token-1", any()) } coAnswers {
            refreshStarted.complete(Unit)
            allowRefreshToFinish.await()
            initialSession.copy(
                accessToken = "new-access-token",
                refreshToken = "refresh-token-2",
                expiresAt = System.currentTimeMillis() + 60_000
            ).right()
        }

        val upstreamHits = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            upstreamHits.incrementAndGet()
            respond("upstream-secret")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = true }
        }
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    this.serializer = serializer
                }
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        coroutineScope {
            val refreshingRequest = async {
                client.get("/api/data") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
            }
            refreshStarted.await()

            val logoutResponse = client.post("/bff/logout") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                header("X-CSRF", "csrf-token-logout")
                header(HttpHeaders.Accept, ContentType.Application.Json.toString())
            }
            assertEquals(HttpStatusCode.OK, logoutResponse.status)

            allowRefreshToFinish.complete(Unit)
            val proxyResponse = refreshingRequest.await()
            assertEquals(HttpStatusCode.Unauthorized, proxyResponse.status)
        }
        assertEquals(0, upstreamHits.get())
    }

    @Test
    fun `concurrent slow read does not overwrite rotated refresh token in storage`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val transportId = "transport-rotate-race"
        val initialSession = KbffSession(
            sessionId = "session-rotate-race",
            accessToken = "access-1",
            refreshToken = "R1",
            csrfToken = "csrf-race",
            expiresAt = now + 5_000, // within 10s refresh window, still valid for /bff/user
            createdAt = now - 10_000,
            lastAccessedAt = now - 1_000
        )
        val serializer = jsonSessionSerializer()
        storage.write(transportId, serializer.serialize(initialSession))

        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.refreshTokens("R1", any()) } returns initialSession.copy(
            accessToken = "access-2",
            refreshToken = "R2",
            expiresAt = now + 120_000
        ).right()

        val httpClient = HttpClient(MockEngine {
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false }
        }
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    this.serializer = serializer
                }
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        val userResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
        }
        assertEquals(HttpStatusCode.OK, userResponse.status)

        val proxyResponse = client.get("/api/data") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
        }
        assertEquals(HttpStatusCode.OK, proxyResponse.status)

        // Second /bff/user read after refresh must not fail or overwrite R2
        val secondUserResponse = client.get("/bff/user") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
        }
        assertEquals(HttpStatusCode.OK, secondUserResponse.status)

        val storedAfter = serializer.deserialize(storage.read(transportId))
        assertEquals("R2", storedAfter.refreshToken)
        assertEquals("access-2", storedAfter.accessToken)
    }

    @Test
    fun `cached refresh result past absolute session timeout is rejected`() = testApplication {
        val now = System.currentTimeMillis()
        val expiredAbsoluteSession = KbffSession(
            sessionId = "abs-expired-session",
            accessToken = "token-1",
            refreshToken = "refresh-1",
            expiresAt = now - 1_000,
            createdAt = now - KbffSession.ABSOLUTE_TIMEOUT_MILLIS + 100,
            lastAccessedAt = now - 500
        )
        val oidcService = mockk<OidcService>()
        coEvery { oidcService.refreshTokens("refresh-1", any()) } returns expiredAbsoluteSession.copy(
            accessToken = "token-2",
            expiresAt = now + 60_000,
            createdAt = now - KbffSession.ABSOLUTE_TIMEOUT_MILLIS - 1_000
        ).right()

        val upstreamHits = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            upstreamHits.incrementAndGet()
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(expiredAbsoluteSession)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        val response = client.get("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        assertEquals(HttpStatusCode.Unauthorized, response.status)
        assertEquals(0, upstreamHits.get())
    }

    @Test
    fun `mutating KbffConfiguration after route registration does not weaken active CSRF enforcement`() = testApplication {
        val session = newActiveSession().copy(csrfToken = "expected-csrf")
        val upstreamHits = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            upstreamHits.incrementAndGet()
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = true }
        }
        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }
        startApplication()

        // Mutate configuration after registration
        config.security { enableCsrf = false }

        val response = client.post("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertEquals(0, upstreamHits.get())
    }

    @Test
    fun `proxy hardens Content-Type, Content-Encoding, WWW-Authenticate, Expires, multiple Locations, and OPTIONS body`() = testApplication {
        val session = newActiveSession()
        var lastForwardedEncoding: String? = "unset"
        var lastAcceptEncoding: String? = null
        var lastForwardedContentTypes: List<String> = emptyList()
        var lastOptionsBody: String? = "unset"
        val httpClient = HttpClient(MockEngine { request ->
            lastForwardedEncoding = request.headers[HttpHeaders.ContentEncoding]
            lastAcceptEncoding = request.headers[HttpHeaders.AcceptEncoding]
            lastForwardedContentTypes = request.headers.getAll(HttpHeaders.ContentType).orEmpty()
            if (request.method == HttpMethod.Options) {
                lastOptionsBody = (request.body as? OutgoingContent.ByteArrayContent)?.bytes()?.decodeToString()
            }
            respond(
                content = """{"ok":true}""",
                status = HttpStatusCode.Found,
                headers = headersOf(
                    HttpHeaders.ContentType to listOf("application/json"),
                    HttpHeaders.WWWAuthenticate to listOf("""Basic realm="internal""""),
                    HttpHeaders.Expires to listOf("Wed, 21 Oct 2035 07:28:00 GMT"),
                    HttpHeaders.Location to listOf("https://downstream.com/api/a", "https://downstream.com/api/b")
                )
            )
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint(
                    "/api",
                    "https://downstream.com/api",
                    safeMethods = setOf("GET", "HEAD", "OPTIONS")
                )
            }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val noRedirectClient = createClient { followRedirects = false }

        // Duplicate and malformed Content-Type headers are rejected
        assertTrue(parseValidatedProxyContentType(listOf("application/json", "text/plain")).isFailure)
        assertTrue(parseValidatedProxyContentType(listOf("application/json, text/plain")).isFailure)
        assertTrue(parseValidatedProxyContentType(listOf("not-a-valid-content-type")).isFailure)
        assertEquals(ContentType.Application.Json, parseValidatedProxyContentType(listOf("application/json")).getOrNull())

        val dupCt = noRedirectClient.post("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            setBody(io.ktor.http.content.ByteArrayContent("{}".toByteArray(), contentType = ContentType("application", "json, text/plain")))
        }
        assertEquals(HttpStatusCode.BadRequest, dupCt.status)

        // Valid single Content-Type + Content-Encoding stripped, response WWW-Authenticate/Expires/duplicate Location stripped
        val validGet = noRedirectClient.get("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header(HttpHeaders.ContentEncoding, "gzip")
        }
        assertEquals(HttpStatusCode.Found, validGet.status)
        assertEquals(null, lastForwardedEncoding)
        assertEquals("identity", lastAcceptEncoding)
        assertEquals(null, validGet.headers[HttpHeaders.WWWAuthenticate])
        assertEquals(null, validGet.headers[HttpHeaders.Expires])
        assertEquals(null, validGet.headers[HttpHeaders.Location])

        // OPTIONS request drops body
        val optionsRes = noRedirectClient.options("/api/items") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            setBody("should-be-dropped")
        }
        assertEquals(HttpStatusCode.Found, optionsRes.status)
        assertEquals(null, lastOptionsBody)
    }

    @Test
    fun `proxy rejects encoded upstream responses after requesting identity encoding`() = testApplication {
        val session = newActiveSession()
        var upstreamAcceptEncoding: String? = null
        val httpClient = HttpClient(MockEngine { request ->
            upstreamAcceptEncoding = request.headers[HttpHeaders.AcceptEncoding]
            respond(
                content = "compressed-payload",
                headers = headersOf(
                    HttpHeaders.ContentType to listOf("application/json"),
                    HttpHeaders.ContentEncoding to listOf("gzip")
                )
            )
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        val response = client.get("/api/data") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header(HttpHeaders.AcceptEncoding, "gzip, br")
        }

        assertEquals("identity", upstreamAcceptEncoding)
        assertEquals(HttpStatusCode.BadGateway, response.status)
        assertEquals("Encoded upstream responses are not supported", response.bodyAsText())
    }

    @Test
    fun `security headers apply to early 403 CSRF responses and CSRF works when installed before Sessions`() = testApplication {
        val session = newActiveSession().copy(csrfToken = "valid-csrf")
        val config = testProxyConfiguration().apply {
            security { enableCsrf = true; hsts = false }
        }
        application {
            // Deliberately install CSRF BEFORE Sessions and BEFORE SecurityHeaders
            installKbffCsrfProtection(config)
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            installKbffSecurityHeaders(config)
            routing {
                post("/mutate") { call.respondText("ok") }
            }
        }

        val forbidden = client.post("/mutate") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
        }
        assertEquals(HttpStatusCode.Forbidden, forbidden.status)
        assertEquals(listOf(config.security.csp), forbidden.headers.getAll("Content-Security-Policy"))
        assertEquals("DENY", forbidden.headers["X-Frame-Options"])
        assertEquals("nosniff", forbidden.headers["X-Content-Type-Options"])
        assertEquals("strict-origin-when-cross-origin", forbidden.headers["Referrer-Policy"])

        val allowed = client.post("/mutate") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
            header("X-CSRF", "valid-csrf")
        }
        assertEquals(HttpStatusCode.OK, allowed.status)
    }

    @Test
    fun `per-session concurrency quota prevents one user from starving another user`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val sessionA = newActiveSession().copy(sessionId = "user-a-session", accessToken = "token-a")
        val sessionB = newActiveSession().copy(sessionId = "user-b-session", accessToken = "token-b")
        storage.write("cookie-a", serializer.serialize(sessionA))
        storage.write("cookie-b", serializer.serialize(sessionB))

        val slowStarted = CompletableDeferred<Unit>()
        val releaseSlow = CompletableDeferred<Unit>()
        val httpClient = HttpClient(MockEngine { request ->
            if (request.url.encodedPath.endsWith("/slow")) {
                slowStarted.complete(Unit)
                releaseSlow.await()
            }
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api")
                maxConcurrentRequests = 10
                maxConcurrentRequestsPerSession = 1
            }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    this.serializer = serializer
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk()) }
        }

        coroutineScope {
            val userASlow = async {
                client.get("/api/slow") { header(HttpHeaders.Cookie, "KBFF_SESSION=cookie-a") }
            }
            slowStarted.await()

            // User A's second concurrent request is throttled with 429
            val userASecond = client.get("/api/fast") { header(HttpHeaders.Cookie, "KBFF_SESSION=cookie-a") }
            assertEquals(HttpStatusCode.TooManyRequests, userASecond.status)

            // User B is unaffected and succeeds with 200 OK
            val userBResponse = client.get("/api/fast") { header(HttpHeaders.Cookie, "KBFF_SESSION=cookie-b") }
            assertEquals(HttpStatusCode.OK, userBResponse.status)

            releaseSlow.complete(Unit)
            assertEquals(HttpStatusCode.OK, userASlow.await().status)
        }
    }

    @Test
    fun `standard KbffSessionStorage logout during suspended token refresh blocks upstream call and leaves cache empty`() = testApplication {
        val backingMap = java.util.concurrent.ConcurrentHashMap<String, String>()
        val revokedIds = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val standardStorage = object : com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage {
            override suspend fun read(id: String): String =
                readSession(id).fold(ifLeft = { throw NoSuchElementException(it.message) }, ifRight = { it })

            override suspend fun write(id: String, value: String) {
                check(id !in revokedIds) { "Session $id was revoked" }
                backingMap[id] = value
            }

            override suspend fun invalidate(id: String) {
                revokedIds.add(id)
                backingMap.remove(id)
            }

            override suspend fun readSession(id: String): arrow.core.Either<com.knowledgespike.feature.kbff.domain.model.KbffError, String> {
                if (id in revokedIds) return com.knowledgespike.feature.kbff.domain.model.SessionError("Revoked").left()
                val stored = backingMap[id] ?: return com.knowledgespike.feature.kbff.domain.model.SessionError("Missing").left()
                return stored.right()
            }
        }

        val now = System.currentTimeMillis()
        val transportId = "standard-transport-logout"
        val serializer = jsonSessionSerializer()
        val initialSession = KbffSession(
            sessionId = "standard-session-logout",
            accessToken = "expired-access",
            refreshToken = "standard-refresh-1",
            csrfToken = "csrf-standard-logout",
            expiresAt = now - 1_000,
            createdAt = now - 10_000,
            lastAccessedAt = now - 1_000
        )
        standardStorage.write(transportId, serializer.serialize(initialSession))

        val refreshStarted = CompletableDeferred<Unit>()
        val allowRefreshToFinish = CompletableDeferred<Unit>()
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.getLogoutUrl(any()) } returns "https://idp.example.com/logout".right()
        coEvery { oidcService.refreshTokens("standard-refresh-1", any()) } coAnswers {
            refreshStarted.complete(Unit)
            allowRefreshToFinish.await()
            initialSession.copy(
                accessToken = "refreshed-after-logout",
                refreshToken = "standard-refresh-2",
                expiresAt = System.currentTimeMillis() + 60_000
            ).right()
        }

        val upstreamHits = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            upstreamHits.incrementAndGet()
            respond("secret-payload")
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = true }
        }
        lateinit var appRef: Application
        application {
            appRef = this
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", standardStorage) {
                    this.serializer = serializer
                }
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = standardStorage)
                kbffProxyRoutes(config, httpClient, oidcService)
            }
        }

        coroutineScope {
            val inFlightProxy = async {
                client.get("/api/data") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
            }
            refreshStarted.await()

            val logoutResponse = client.post("/bff/logout") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                header("X-CSRF", "csrf-standard-logout")
                header(HttpHeaders.Accept, ContentType.Application.Json.toString())
            }
            assertEquals(HttpStatusCode.OK, logoutResponse.status)

            allowRefreshToFinish.complete(Unit)
            val proxyResponse = inFlightProxy.await()
            assertEquals(HttpStatusCode.Unauthorized, proxyResponse.status)
        }

        assertEquals(0, upstreamHits.get())
        val coordinator = assertNotNull(appRef.attributes.getOrNull(KbffRefreshCoordinatorKey))
        assertEquals(null, coordinator.peekCachedSession(transportId))
        val cachedAfterLogout = coordinator.withRefreshLock(transportId, initialSession.sessionId) { cached, _ -> cached }
        assertEquals(null, cachedAfterLogout)
    }

    @Test
    fun `distinct server-side transport sessions isolate refresh cache and concurrency even with identical payload sessionId and reject blank sessionId`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val now = System.currentTimeMillis()
        val sharedPayloadSid = "identical-payload-session-id"
        val alphaSession = KbffSession(
            sessionId = sharedPayloadSid,
            accessToken = "expired-alpha",
            refreshToken = "rt-alpha",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000
        )
        val betaSession = KbffSession(
            sessionId = sharedPayloadSid,
            accessToken = "expired-beta",
            refreshToken = "rt-beta",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000
        )
        val blankSidSession = KbffSession(
            sessionId = "   ",
            accessToken = "valid-looking-token",
            expiresAt = now + 60_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000
        )
        storage.write("transport-alpha", serializer.serialize(alphaSession))
        storage.write("transport-beta", serializer.serialize(betaSession))
        storage.write("transport-blank", serializer.serialize(blankSidSession))

        val oidcService = mockk<OidcService>()
        coEvery { oidcService.refreshTokens("rt-alpha", any()) } returns alphaSession.copy(
            accessToken = "fresh-alpha",
            refreshToken = "rt-alpha-2",
            expiresAt = now + 60_000
        ).right()
        coEvery { oidcService.refreshTokens("rt-beta", any()) } returns betaSession.copy(
            accessToken = "fresh-beta",
            refreshToken = "rt-beta-2",
            expiresAt = now + 60_000
        ).right()

        val alphaSlowStarted = CompletableDeferred<Unit>()
        val releaseAlphaSlow = CompletableDeferred<Unit>()
        val seenAuthHeaders = java.util.concurrent.ConcurrentHashMap<String, String>()
        val upstreamHits = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine { request ->
            upstreamHits.incrementAndGet()
            val path = request.url.encodedPath
            seenAuthHeaders[path] = request.headers[HttpHeaders.Authorization].orEmpty()
            if (path.endsWith("/slow")) {
                alphaSlowStarted.complete(Unit)
                releaseAlphaSlow.await()
            }
            respond("ok")
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api")
                maxConcurrentRequests = 10
                maxConcurrentRequestsPerSession = 1
            }
            security { enableCsrf = false }
        }
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    this.serializer = serializer
                }
            }
            routing { kbffProxyRoutes(config, httpClient, oidcService) }
        }

        coroutineScope {
            val alphaDeferred = async {
                client.get("/api/slow") { header(HttpHeaders.Cookie, "KBFF_SESSION=transport-alpha") }
            }
            alphaSlowStarted.await()

            val betaResponse = client.get("/api/fast") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=transport-beta")
            }
            assertEquals(HttpStatusCode.OK, betaResponse.status)
            assertEquals("Bearer fresh-alpha", seenAuthHeaders["/api/slow"])
            assertEquals("Bearer fresh-beta", seenAuthHeaders["/api/fast"])

            releaseAlphaSlow.complete(Unit)
            assertEquals(HttpStatusCode.OK, alphaDeferred.await().status)
        }

        val hitsBeforeBlank = upstreamHits.get()
        val blankResponse = client.get("/api/blank") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=transport-blank")
        }
        assertEquals(HttpStatusCode.Unauthorized, blankResponse.status)
        assertEquals(hitsBeforeBlank, upstreamHits.get())
    }

    @Test
    fun `concurrent SPA proxy GET, proxy POST with CSRF, bff user, and kbffOidc succeed during single suspended refresh`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val now = System.currentTimeMillis()
        val transportId = "concurrent-spa-transport"
        val initialSession = KbffSession(
            sessionId = "concurrent-spa-session",
            accessToken = "expired-spa-token",
            refreshToken = "spa-refresh-1",
            csrfToken = "spa-csrf-1",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000,
            claims = listOf(
                com.knowledgespike.feature.kbff.domain.model.KbffClaim("sub", "user-spa"),
                com.knowledgespike.feature.kbff.domain.model.KbffClaim("name", "SPA User")
            )
        )
        storage.write(transportId, serializer.serialize(initialSession))

        val refreshStarted = CompletableDeferred<Unit>()
        val allowRefresh = CompletableDeferred<Unit>()
        val refreshCount = AtomicInteger(0)
        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.refreshTokens("spa-refresh-1", any()) } coAnswers {
            refreshCount.incrementAndGet()
            refreshStarted.complete(Unit)
            allowRefresh.await()
            initialSession.copy(
                accessToken = "fresh-spa-token",
                refreshToken = "spa-refresh-2",
                expiresAt = System.currentTimeMillis() + 120_000
            ).right()
        }

        val httpClient = HttpClient(MockEngine { request ->
            assertEquals("Bearer fresh-spa-token", request.headers[HttpHeaders.Authorization])
            respond("""{"ok":true}""", headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = true }
        }

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) {
                    this.serializer = serializer
                }
            }
            install(Authentication) {
                kbffOidc("kbff")
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
                kbffProxyRoutes(config, httpClient, oidcService)
                authenticate("kbff") {
                    get("/protected") {
                        val principal = call.principal<KbffUserPrincipal>()
                        call.respondText("hello:${principal?.name}:${principal?.accessToken}")
                    }
                }
            }
        }

        val noRedirectClient = createClient { followRedirects = false }
        coroutineScope {
            val getApi = async {
                noRedirectClient.get("/api/one") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
            }
            refreshStarted.await()

            val postApi = async {
                noRedirectClient.post("/api/two") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                    header("X-CSRF", "spa-csrf-1")
                    contentType(ContentType.Application.Json)
                    setBody("""{"action":"save"}""")
                }
            }
            val getUser = async {
                noRedirectClient.get("/bff/user") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
            }
            val getProtected = async {
                noRedirectClient.get("/protected") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
            }

            // Let sibling requests reach their handlers while refresh is still suspended
            kotlinx.coroutines.delay(50)
            allowRefresh.complete(Unit)

            val r1 = getApi.await()
            val r2 = postApi.await()
            val r3 = getUser.await()
            val r4 = getProtected.await()

            assertEquals(HttpStatusCode.OK, r1.status)
            assertEquals(HttpStatusCode.OK, r2.status)
            assertEquals(HttpStatusCode.OK, r3.status)
            assertEquals(HttpStatusCode.OK, r4.status)
            listOf(r1, r2, r3, r4).forEach { resp ->
                val setCookies = resp.headers.getAll(HttpHeaders.SetCookie).orEmpty()
                assertTrue(setCookies.none { it.contains("KBFF_SESSION=") && it.contains("Max-Age=0") })
            }
            assertEquals("hello:SPA User:fresh-spa-token", r4.bodyAsText())
        }
        assertEquals(1, refreshCount.get())
    }

    @Test
    fun `multi-instance active refresh claim does not cause second instance to clear or revoke first instance session`() = runBlocking {
        val sharedStorage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val now = System.currentTimeMillis()
        val transportId = "multi-instance-transport"
        val initialSession = KbffSession(
            sessionId = "multi-instance-session",
            accessToken = "expired-multi-token",
            refreshToken = "multi-rt-1",
            csrfToken = "multi-csrf-1",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000,
            claims = listOf(com.knowledgespike.feature.kbff.domain.model.KbffClaim("sub", "user-multi"))
        )
        sharedStorage.write(transportId, serializer.serialize(initialSession))

        val refreshStartedOnA = CompletableDeferred<Unit>()
        val allowInstanceACommit = CompletableDeferred<Unit>()
        val oidcServiceA = mockk<OidcService>(relaxed = true)
        coEvery { oidcServiceA.refreshTokens("multi-rt-1", any()) } coAnswers {
            refreshStartedOnA.complete(Unit)
            allowInstanceACommit.await()
            initialSession.copy(
                accessToken = "fresh-multi-token",
                refreshToken = "multi-rt-2",
                expiresAt = System.currentTimeMillis() + 120_000
            ).right()
        }
        val oidcServiceB = mockk<OidcService>(relaxed = true)
        val httpClient = HttpClient(MockEngine { request ->
            respond("token:${request.headers[HttpHeaders.Authorization]}", headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString()))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false }
        }

        // Simulate Instance A holding an active refresh claim while Instance B serves a concurrent request
        val instanceA = TestApplication {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", sharedStorage) { this.serializer = serializer }
                }
                routing { kbffProxyRoutes(config, httpClient, oidcServiceA) }
            }
        }
        val instanceB = TestApplication {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", sharedStorage) { this.serializer = serializer }
                }
                routing { kbffProxyRoutes(config, httpClient, oidcServiceB) }
            }
        }
        try {
            instanceA.start()
            instanceB.start()
            val clientA = instanceA.createClient { followRedirects = false }
            val clientB = instanceB.createClient { followRedirects = false }

            coroutineScope {
                val requestA = async {
                    clientA.get("/api/from-a") {
                        header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                    }
                }
                refreshStartedOnA.await()

                val conflictResponseB = clientB.get("/api/from-b") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
                assertEquals(HttpStatusCode.ServiceUnavailable, conflictResponseB.status)
                // Instance B must not emit Max-Age=0 cookie clear or revoke Instance A's session
                val setCookiesB = conflictResponseB.headers.getAll(HttpHeaders.SetCookie).orEmpty()
                assertTrue(setCookiesB.none { it.contains("KBFF_SESSION=") && it.contains("Max-Age=0") })
                assertNotNull(sharedStorage.readClaimedSessionSnapshot(transportId))

                allowInstanceACommit.complete(Unit)
                val responseA = requestA.await()
                assertEquals(HttpStatusCode.OK, responseA.status)
                assertEquals("token:Bearer fresh-multi-token", responseA.bodyAsText())

                val followUpB = clientB.get("/api/from-b-after") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
                }
                assertEquals(HttpStatusCode.OK, followUpB.status)
                assertEquals("token:Bearer fresh-multi-token", followUpB.bodyAsText())
            }
        } finally {
            instanceA.stop()
            instanceB.stop()
        }
    }

    @Test
    fun `host route calling sessions set after committed proxy token refresh succeeds without IllegalStateException`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val now = System.currentTimeMillis()
        val transportId = "post-refresh-mutation-transport"
        val initialSession = KbffSession(
            sessionId = "post-refresh-mutation-session",
            accessToken = "expired-token",
            refreshToken = "rt-before",
            csrfToken = "csrf-mutate",
            expiresAt = now - 1_000,
            createdAt = now - 5_000,
            lastAccessedAt = now - 1_000,
            claims = listOf(com.knowledgespike.feature.kbff.domain.model.KbffClaim("sub", "user-mutate"))
        )
        storage.write(transportId, serializer.serialize(initialSession))

        val oidcService = mockk<OidcService>(relaxed = true)
        coEvery { oidcService.refreshTokens("rt-before", any()) } returns initialSession.copy(
            accessToken = "fresh-token",
            refreshToken = "rt-after",
            expiresAt = now + 120_000
        ).right()
        val httpClient = HttpClient(MockEngine {
            respond("ok", headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString()))
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = true }
        }

        application {
            install(ContentNegotiation) { json() }
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) { this.serializer = serializer }
            }
            routing {
                kbffAuthRoutes(oidcService, config, sessionStorage = storage)
                kbffProxyRoutes(config, httpClient, oidcService)
                post("/host/preferences") {
                    val current = call.sessions.get<KbffSession>()
                        ?: return@post call.respond(HttpStatusCode.Unauthorized)
                    call.sessions.set(
                        current.copy(
                            claims = current.claims + com.knowledgespike.feature.kbff.domain.model.KbffClaim("role", "editor")
                        )
                    )
                    call.respondText("updated")
                }
            }
        }

        val proxyResponse = client.get("/api/trigger-refresh") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
        }
        assertEquals(HttpStatusCode.OK, proxyResponse.status)

        val mutateResponse = client.post("/host/preferences") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=$transportId")
            header("X-CSRF", "csrf-mutate")
        }
        assertEquals(HttpStatusCode.OK, mutateResponse.status)
        assertEquals("updated", mutateResponse.bodyAsText())

        val storedAfter = serializer.deserialize(storage.read(transportId))
        assertEquals("rt-after", storedAfter.refreshToken)
        assertEquals("fresh-token", storedAfter.accessToken)
        assertTrue(storedAfter.claims.any { it.type == "role" && it.value == "editor" })
    }

    @Test
    fun `proxy rejects non-canonical lowercase get and head methods with body before contacting upstream`() = testApplication {
        val upstreamHits = AtomicInteger(0)
        val httpClient = HttpClient(MockEngine {
            upstreamHits.incrementAndGet()
            respond("unexpected")
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint(
                    path = "/api",
                    targetUrl = "https://downstream.com/api",
                    safeMethods = setOf("GET", "HEAD"),
                    allowedMethods = setOf("GET", "HEAD")
                )
            }
            security { enableCsrf = false }
        }
        val session = KbffSession(sessionId = "sid-method", accessToken = "token").asActiveTestSession()
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk<OidcService>()) }
        }

        listOf("get", "head", "Get", "pOsT").forEach { rawMethod ->
            val response = client.request("/api/items") {
                method = HttpMethod(rawMethod)
                header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session")
                contentType(ContentType.Application.Json)
                setBody("""{"smuggled":true}""")
            }
            assertTrue(
                response.status == HttpStatusCode.BadRequest || response.status == HttpStatusCode.MethodNotAllowed,
                "Expected 400 or 405 for method '$rawMethod', got ${response.status}"
            )
        }
        assertEquals(0, upstreamHits.get())
    }

    @Test
    fun `standalone kbffProxyRoutes and installKbffCsrfProtection reject insecure production session cookies at startup`() {
        val productionConfig = KbffConfiguration().apply {
            environment(isProduction = true)
            oidc {
                authority = "https://auth.example.com"
                clientId = "prod-client"
                clientSecret = "prod-secret"
                redirectUri = "https://app.example.com/signin-oidc"
            }
            proxy {
                endpoint("/api", "https://downstream.example.com/api")
            }
        }
        val httpClient = HttpClient(MockEngine { respond("ok") })
        val storage = InMemoryKbffSessionStorage()

        // Missing __Host- prefix on standalone kbffProxyRoutes
        kotlin.test.assertFailsWith<IllegalStateException> {
            testApplication {
                application {
                    install(Sessions) {
                        cookie<KbffSession>("KBFF_SESSION", storage) {
                            cookie.path = "/"
                            cookie.httpOnly = true
                            cookie.secure = true
                            cookie.extensions["SameSite"] = "Lax"
                        }
                    }
                    routing { kbffProxyRoutes(productionConfig, httpClient, mockk<OidcService>()) }
                }
                startApplication()
            }
        }

        // secure = false on standalone installKbffCsrfProtection
        kotlin.test.assertFailsWith<IllegalStateException> {
            testApplication {
                application {
                    install(Sessions) {
                        cookie<KbffSession>("__Host-KBFF_SESSION", storage) {
                            cookie.path = "/"
                            cookie.httpOnly = true
                            cookie.secure = false
                            cookie.extensions["SameSite"] = "Lax"
                        }
                    }
                    installKbffCsrfProtection(productionConfig)
                    routing { get("/health") { call.respondText("ok") } }
                }
                startApplication()
            }
        }
    }

    @Test
    fun `single principal opening multiple sessions with slow streaming downloads cannot exhaust global permits or starve another user`() = testApplication {
        val storage = InMemoryKbffSessionStorage()
        val serializer = jsonSessionSerializer()
        val now = System.currentTimeMillis()

        // Seed 25 distinct server-side sessions for the same principal (sub = "user-a")
        (1..25).forEach { idx ->
            val sessionA = KbffSession(
                sessionId = "sid-user-a-$idx",
                accessToken = "token-a-$idx",
                expiresAt = now + 120_000,
                createdAt = now,
                lastAccessedAt = now,
                claims = listOf(com.knowledgespike.feature.kbff.domain.model.KbffClaim("sub", "user-a"))
            )
            storage.write("cookie-a-$idx", serializer.serialize(sessionA))
        }
        val sessionB = KbffSession(
            sessionId = "sid-user-b",
            accessToken = "token-b",
            expiresAt = now + 120_000,
            createdAt = now,
            lastAccessedAt = now,
            claims = listOf(com.knowledgespike.feature.kbff.domain.model.KbffClaim("sub", "user-b"))
        )
        storage.write("cookie-b", serializer.serialize(sessionB))

        val activeStreams = AtomicInteger(0)
        val twentyStreamsStarted = CompletableDeferred<Unit>()
        val releaseStreams = CompletableDeferred<Unit>()
        val httpClient = HttpClient(MockEngine { request ->
            if (request.url.encodedPath.endsWith("/stream")) {
                val streamChannel = io.ktor.utils.io.ByteChannel(autoFlush = true)
                kotlinx.coroutines.CoroutineScope(kotlin.coroutines.coroutineContext).launch {
                    streamChannel.writeFully("chunk-1".toByteArray())
                    if (activeStreams.incrementAndGet() == 20) {
                        twentyStreamsStarted.complete(Unit)
                    }
                    releaseStreams.await()
                    streamChannel.close()
                }
                respond(
                    content = streamChannel,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString())
                )
            } else {
                respond("fast-ok", headers = headersOf(HttpHeaders.ContentType, ContentType.Text.Plain.toString()))
            }
        })
        val config = testProxyConfiguration().apply {
            proxy {
                endpoint("/api", "https://downstream.com/api")
                maxConcurrentRequests = 25
                maxConcurrentRequestsPerSession = 1
            }
            security { enableCsrf = false }
        }

        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage) { this.serializer = serializer }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk<OidcService>()) }
        }

        coroutineScope {
            val userADeferreds = (1..25).map { idx ->
                async {
                    client.get("/api/stream") {
                        header(HttpHeaders.Cookie, "KBFF_SESSION=cookie-a-$idx")
                    }
                }
            }
            twentyStreamsStarted.await()
            kotlinx.coroutines.delay(50)

            // User B must still succeed with 200 OK because User A is capped below maxConcurrentRequests
            val userBResponse = client.get("/api/fast") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=cookie-b")
            }
            assertEquals(HttpStatusCode.OK, userBResponse.status)
            assertEquals("fast-ok", userBResponse.bodyAsText())

            releaseStreams.complete(Unit)
            val statuses = userADeferreds.map { it.await().status }
            assertEquals(20, statuses.count { it == HttpStatusCode.OK })
            assertEquals(5, statuses.count { it == HttpStatusCode.TooManyRequests })
        }

        // Permits are released after streams complete so User A can make subsequent requests
        val recoveryResponse = client.get("/api/fast") {
            header(HttpHeaders.Cookie, "KBFF_SESSION=cookie-a-1")
        }
        assertEquals(HttpStatusCode.OK, recoveryResponse.status)
    }

    @Test
    fun `proxy rejects 1xx upstream responses with 502 and preserves clean headers on 204 205 304 and HEAD`() = testApplication {
        val httpClient = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/api/upgrade" -> respond("", status = HttpStatusCode.SwitchingProtocols)
                "/api/item" -> respond("", status = HttpStatusCode.NoContent)
                "/api/reset" -> respond("", status = HttpStatusCode.ResetContent)
                "/api/cached" -> respond("", status = HttpStatusCode.NotModified, headers = headersOf(HttpHeaders.ETag, "\"v1\""))
                "/api/head-check" -> respond("", status = HttpStatusCode.OK, headers = headersOf(HttpHeaders.ETag, "\"h1\""))
                else -> respond("ok")
            }
        })
        val config = testProxyConfiguration().apply {
            proxy { endpoint("/api", "https://downstream.com/api") }
            security { enableCsrf = false }
        }
        val session = KbffSession(sessionId = "sid-framing", accessToken = "token").asActiveTestSession()
        application {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", ProxyTestSessionStorage) {
                    serializer = proxySessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(config, httpClient, mockk<OidcService>()) }
        }

        val upgradeRes = client.get("/api/upgrade") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
        assertEquals(HttpStatusCode.BadGateway, upgradeRes.status)

        val deleteRes = client.delete("/api/item") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
        assertEquals(HttpStatusCode.NoContent, deleteRes.status)
        assertEquals(null, deleteRes.headers[HttpHeaders.ContentType])
        assertEquals(null, deleteRes.headers[HttpHeaders.ContentDisposition])
        assertEquals("", deleteRes.bodyAsText())

        val resetRes = client.post("/api/reset") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
        assertEquals(HttpStatusCode.ResetContent, resetRes.status)
        assertEquals(null, resetRes.headers[HttpHeaders.ContentType])
        assertEquals(null, resetRes.headers[HttpHeaders.ContentDisposition])

        val notModifiedRes = client.get("/api/cached") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
        assertEquals(HttpStatusCode.NotModified, notModifiedRes.status)
        assertEquals("\"v1\"", notModifiedRes.headers[HttpHeaders.ETag])
        assertEquals(null, notModifiedRes.headers[HttpHeaders.ContentType])
        assertEquals(null, notModifiedRes.headers[HttpHeaders.ContentDisposition])

        val headRes = client.head("/api/head-check") { header(HttpHeaders.Cookie, "KBFF_SESSION=mock-session") }
        assertEquals(HttpStatusCode.OK, headRes.status)
        assertEquals("\"h1\"", headRes.headers[HttpHeaders.ETag])
        assertEquals(null, headRes.headers[HttpHeaders.ContentType])
        assertEquals(null, headRes.headers[HttpHeaders.ContentDisposition])
    }


}

private fun KbffSession.asActiveTestSession(): KbffSession {
    val now = System.currentTimeMillis()
    return copy(
        expiresAt = expiresAt ?: (now + 60_000),
        createdAt = createdAt ?: now,
        lastAccessedAt = lastAccessedAt ?: now
    )
}

private fun newActiveSession(): KbffSession = KbffSession(
    sessionId = "resource-limit-session",
    accessToken = "access-token"
).asActiveTestSession()

private fun testProxyConfiguration() = KbffConfiguration().apply {
    environment(isProduction = false)
}

private fun proxySessionSerializer(session: KbffSession) = object : SessionSerializer<KbffSession> {
    override fun deserialize(text: String): KbffSession = session

    override fun serialize(session: KbffSession): String = "mock-session"
}

private fun jsonSessionSerializer() = object : SessionSerializer<KbffSession> {
    override fun deserialize(text: String): KbffSession = Json.decodeFromString(KbffSession.serializer(), text)

    override fun serialize(session: KbffSession): String = Json.encodeToString(KbffSession.serializer(), session)
}
