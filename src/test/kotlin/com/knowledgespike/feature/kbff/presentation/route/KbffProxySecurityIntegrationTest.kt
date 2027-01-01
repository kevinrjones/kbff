package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import com.sun.net.httpserver.HttpServer
import io.ktor.client.*
import io.ktor.client.engine.cio.*
import io.ktor.client.plugins.*
import io.ktor.client.plugins.cookies.*
import io.ktor.client.request.*
import io.ktor.client.statement.bodyAsText
import io.ktor.http.*
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.server.testing.*
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.mockk.mockk
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.security.KeyStore
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class KbffProxySecurityIntegrationTest {

    private object StaticSessionStorage : SessionStorage {
        override suspend fun read(id: String): String = "integration-session"

        override suspend fun write(id: String, value: String) = Unit

        override suspend fun invalidate(id: String) = Unit
    }

    @Test
    fun `proxy buffers accepted request bodies within the limit and frames them with content length`() = testApplication {
        val receivedBody = AtomicReference(ByteArray(0))
        val receivedTransferEncoding = AtomicReference("")
        val receivedContentLength = AtomicReference("")
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/upload") { exchange ->
                receivedTransferEncoding.set(exchange.requestHeaders.getFirst("Transfer-Encoding").orEmpty())
                receivedContentLength.set(exchange.requestHeaders.getFirst("Content-Length").orEmpty())
                receivedBody.set(exchange.requestBody.use { it.readBytes() })
                val response = "uploaded".toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api")
        val session = authenticatedSession()
        val body = ByteArray(32 * 1024) { (it % 255).toByte() }

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val response = client.post("/api/upload") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                setBody(ByteReadChannel(body))
            }

            assertEquals(HttpStatusCode.OK, response.status)
            assertTrue(body.contentEquals(receivedBody.get()))
            assertEquals("", receivedTransferEncoding.get())
            assertEquals(body.size.toString(), receivedContentLength.get())
        } finally {
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `query proxy parameter cannot escape configured upstream base path`() = testApplication {
        val normalizedPath = AtomicReference("")
        val forwardedQuery = AtomicReference("")
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { exchange ->
                val path = exchange.requestURI.normalize().path
                normalizedPath.set(path)
                forwardedQuery.set(exchange.requestURI.rawQuery.orEmpty())
                val response = path.toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val response = client.get("/api/safe?proxy=../admin&proxy=../../private&tag=one&tag=two") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }

            assertEquals(HttpStatusCode.OK, response.status)
            assertEquals("/api/safe", normalizedPath.get())
            assertEquals(
                listOf("../admin", "../../private"),
                parseQueryString(forwardedQuery.get()).getAll("proxy")
            )
            assertEquals(listOf("one", "two"), parseQueryString(forwardedQuery.get()).getAll("tag"))

            val encodedPathResponse = client.get("/api/safe%20name?tag=one&tag=two") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.OK, encodedPathResponse.status)
            assertEquals("/api/safe name", normalizedPath.get())
            assertEquals(listOf("one", "two"), parseQueryString(forwardedQuery.get()).getAll("tag"))
        } finally {
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `proxy rejects caller query keys that collide with configured target keys`() = testApplication {
        val upstreamHits = AtomicReference(0)
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { exchange ->
                upstreamHits.updateAndGet { it + 1 }
                val query = parseQueryString(exchange.requestURI.rawQuery.orEmpty())
                val response = "tenant=${query.getAll("tenant")?.lastOrNull()},policy=${query.getAll("policy")?.lastOrNull()}".toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api?ten%61nt=trusted&policy=read")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val queries = listOf(
                "tenant=attacker",
                "te%6Eant=attacker",
                "tenant=trusted",
                "tag=one&tenant=attacker&tenant=other",
                "policy=write"
            )
            val responses = queries.map { query ->
                client.get("/api/items?$query") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                }
            }

            assertEquals(
                List(queries.size) { HttpStatusCode.BadRequest },
                responses.map { it.status },
                "Upstream last-value selections: ${responses.map { it.bodyAsText() }}"
            )
            assertEquals(0, upstreamHits.get())
        } finally {
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `proxy preserves configured and repeated noncolliding caller query parameters`() = testApplication {
        val forwardedQuery = AtomicReference("")
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { exchange ->
                forwardedQuery.set(exchange.requestURI.rawQuery.orEmpty())
                val response = "ok".toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api?tenant=trusted&scope=read&scope=write")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val response = client.get("/api/items?tag=one&tag=two&filter=hello%20world") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }

            assertEquals(HttpStatusCode.OK, response.status)
            val query = parseQueryString(forwardedQuery.get())
            assertEquals(listOf("trusted"), query.getAll("tenant"))
            assertEquals(listOf("read", "write"), query.getAll("scope"))
            assertEquals(listOf("one", "two"), query.getAll("tag"))
            assertEquals(listOf("hello world"), query.getAll("filter"))
        } finally {
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `proxy rejects encoded dot segments before contacting upstream`() = testApplication {
        val upstreamHits = AtomicReference(0)
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { exchange ->
                upstreamHits.updateAndGet { it + 1 }
                val response = exchange.requestURI.normalize().path.toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val response = client.get("/api/%2e%2e/admin") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }

            assertEquals(HttpStatusCode.BadRequest, response.status)
            assertEquals(0, upstreamHits.get())
        } finally {
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `proxy rejects encoded separators and double encoded segments`() = testApplication {
        val upstreamHits = AtomicReference(0)
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { exchange ->
                upstreamHits.updateAndGet { it + 1 }
                val response = exchange.requestURI.normalize().path.toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            listOf(
                "/api/safe%2Fadmin",
                "/api/safe%5Cadmin",
                "/api/%252e%252e/admin"
            ).forEach { path ->
                val response = client.get(path) {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                }
                assertEquals(HttpStatusCode.BadRequest, response.status, path)
            }
            assertEquals(0, upstreamHits.get())
        } finally {
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `proxy forwards only allowed request headers and one session bearer`() = testApplication {
        val receivedHeaders = AtomicReference<Map<String, List<String>>>(emptyMap())
        val receivedBody = AtomicReference("")
        val upstream = embeddedServer(Netty, host = "0.0.0.0", port = 0) {
            routing {
                get("/seed-cookie") {
                    call.response.headers.append(HttpHeaders.SetCookie, "client-default-cookie=client-default-value; Path=/")
                    call.respondText("cookie seeded")
                }
                post("/api/resource") {
                    receivedBody.set(call.receiveText())
                    receivedHeaders.set(
                        listOf(
                            HttpHeaders.Authorization,
                            HttpHeaders.Cookie,
                            HttpHeaders.Accept,
                            HttpHeaders.AcceptLanguage,
                            HttpHeaders.ContentType,
                            HttpHeaders.Connection,
                            "X-CSRF",
                            "X-Forwarded-For",
                            "X-Authenticated-User",
                            "X-Client-Default"
                        ).associate { header ->
                            header.lowercase() to call.request.headers.getAll(header).orEmpty()
                        }
                    )
                    call.respondText("ok")
                }
            }
        }.start(wait = false)
        val port = upstream.engine.resolvedConnectors().single().port
        val suppliedClient = HttpClient(CIO) {
            followRedirects = true
            defaultRequest {
                header("X-Client-Default", "client-default")
                header(HttpHeaders.Authorization, "Bearer client-default-token")
            }
            install(HttpCookies) {
                storage = AcceptAllCookiesStorage()
            }
        }
        suppliedClient.get("http://127.0.0.1:$port/seed-cookie")
        val configuration = proxyConfiguration("http://127.0.0.1:$port/api")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val requestBody = """{"player":"sample"}"""
            val response = client.post("/api/resource") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session; browser-cookie=secret")
                header(HttpHeaders.Authorization, "Basic browser-credential")
                header(HttpHeaders.Authorization, "Bearer caller-token")
                header("X-CSRF", "browser-csrf-token")
                header("X-Forwarded-For", "198.51.100.10")
                header("X-Authenticated-User", "attacker")
                header(HttpHeaders.AcceptLanguage, "en")
                header(HttpHeaders.Accept, "application/json")
                contentType(ContentType.Application.Json)
                setBody(requestBody)
            }

            assertEquals(HttpStatusCode.OK, response.status)
            val captured = receivedHeaders.get()
            assertEquals(listOf("Bearer session-access-token"), captured[HttpHeaders.Authorization.lowercase()])
            assertTrue(captured[HttpHeaders.Accept.lowercase()].orEmpty().contains("application/json"))
            assertTrue(captured[HttpHeaders.AcceptLanguage.lowercase()].orEmpty().contains("en"))
            assertTrue(captured[HttpHeaders.ContentType.lowercase()].orEmpty().any { it.startsWith("application/json") })
            assertEquals(requestBody, receivedBody.get())
            assertFalse(captured.values.flatten().any { value ->
                listOf(
                    "browser-cookie",
                    "browser-csrf-token",
                    "198.51.100.10",
                    "attacker",
                    "client-default",
                    "client-default-cookie",
                    "client-default-value",
                    "client-default-token",
                    "caller-token"
                ).any(value::contains)
            })
            assertTrue(captured[HttpHeaders.Cookie.lowercase()].isNullOrEmpty())
            assertTrue(captured["x-csrf"].isNullOrEmpty())
            assertTrue(captured["x-forwarded-for"].isNullOrEmpty())
            assertTrue(captured["x-authenticated-user"].isNullOrEmpty())
            assertTrue(captured[HttpHeaders.Connection.lowercase()].isNullOrEmpty())
            assertTrue(captured["x-client-default"].isNullOrEmpty())

            val connectionNominatedResponse = client.post("/api/resource") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                header(HttpHeaders.ContentType, "application/json")
                header(HttpHeaders.Connection, HttpHeaders.ContentType)
                setBody(requestBody)
            }
            assertEquals(HttpStatusCode.OK, connectionNominatedResponse.status)
            assertFalse(
                receivedHeaders.get()[HttpHeaders.ContentType.lowercase()].orEmpty()
                    .any { it.startsWith("application/json") }
            )
        } finally {
            suppliedClient.close()
            upstream.stop(0, 1000)
        }
    }

    @Test
    fun `proxy does not follow same-host cross-host or internal redirects`() = testApplication {
        val destinationHits = AtomicReference(0)
        val internalHits = AtomicReference(0)
        lateinit var primaryBaseUrl: String
        val primary = embeddedServer(Netty, host = "0.0.0.0", port = 0) {
            routing {
                get("/api/{kind}") {
                    val location = when (call.parameters["kind"]) {
                        "same-host" -> "$primaryBaseUrl/redirect-destination"
                        "cross-host" -> primaryBaseUrl.replace("127.0.0.1", "localhost") + "/redirect-destination"
                        "internal" -> call.request.queryParameters["internal"]!!
                        else -> error("Unknown redirect case")
                    }
                    call.response.headers.append(HttpHeaders.Location, location)
                    call.respond(HttpStatusCode.Found)
                }
                get("/redirect-destination") {
                    destinationHits.updateAndGet { it + 1 }
                    call.respondText("followed")
                }
            }
        }.start(wait = false)
        val primaryPort = primary.engine.resolvedConnectors().single().port
        primaryBaseUrl = "http://127.0.0.1:$primaryPort"
        val internal = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            routing {
                get("/internal-target") {
                    internalHits.updateAndGet { it + 1 }
                    call.respondText("internal service reached")
                }
            }
        }.start(wait = false)
        val internalPort = internal.engine.resolvedConnectors().single().port
        val suppliedClient = HttpClient(CIO) {
            followRedirects = true
        }
        val configuration = proxyConfiguration("$primaryBaseUrl/api")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val redirectDisabledClient = createClient { followRedirects = false }
            listOf("same-host", "cross-host").forEach { kind ->
                val response = redirectDisabledClient.get("/api/$kind") {
                    header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                }
                assertEquals(HttpStatusCode.Found, response.status, "$kind redirect must not be followed")
            }
            val internalResponse = redirectDisabledClient.get("/api/internal?internal=http://127.0.0.1:$internalPort/internal-target") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.Found, internalResponse.status, "internal redirect must not be followed")
            assertEquals(0, destinationHits.get())
            assertEquals(0, internalHits.get())
        } finally {
            suppliedClient.close()
            internal.stop(0, 1000)
            primary.stop(0, 1000)
        }
    }

    @Test
    fun `redirect following client cannot replay unsafe proxy request on host routes`() = runBlocking {
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/") { exchange ->
                val status = exchange.requestURI.path.substringAfterLast('/').toInt()
                exchange.responseHeaders.add("Location", "/host-mutation")
                exchange.sendResponseHeaders(status, -1)
                exchange.close()
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api")
        val session = authenticatedSession()
        val received = AtomicReference<List<String>>(emptyList())
        val bff = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                    serializer = sessionSerializer(session)
                }
            }
            routing {
                post("/control") {
                    call.response.headers.append(HttpHeaders.Location, "/host-mutation")
                    call.respond(HttpStatusCode.TemporaryRedirect)
                }
                post("/host-mutation") {
                    received.set(listOf(call.request.httpMethod.value, call.receiveText(), call.request.headers["X-CSRF"].orEmpty()))
                    call.respond(HttpStatusCode.OK)
                }
                kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
            }
        }.start(wait = false)
        try {
            val port = bff.engine.resolvedConnectors().single().port
            val client = java.net.http.HttpClient.newBuilder()
                .followRedirects(java.net.http.HttpClient.Redirect.ALWAYS)
                .build()
            fun send(path: String): HttpResponse<String> = client.send(
                HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path"))
                    .header("Cookie", "KBFF_SESSION=integration-session")
                    .header("X-CSRF", "session-csrf")
                    .POST(HttpRequest.BodyPublishers.ofString("sensitive-body"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            )

            assertEquals(200, send("/control").statusCode())
            assertEquals(listOf("POST", "sensitive-body", "session-csrf"), received.get())
            received.set(emptyList())
            listOf(307, 308).forEach { status ->
                val response = send("/api/$status")
                assertEquals(502, response.statusCode())
                assertTrue(response.headers().firstValue("Location").isEmpty)
                assertTrue(received.get().isEmpty())
            }
        } finally {
            bff.stop(0, 1000)
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `chrome does not execute proxied active content`() = runBlocking {
        val chrome = Path.of("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        assumeTrue(Files.isExecutable(chrome), "Local Chrome is not available")
        val mediaTypes = mapOf(
            "html" to "text/html",
            "svg" to "image/svg+xml",
            "xml" to "application/xml",
            "xsl" to "text/xsl",
            "multipart" to "multipart/x-mixed-replace; boundary=example"
        )
        val upstreamHits = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val executed = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/") { exchange ->
                val kind = exchange.requestURI.path.substringAfterLast('/')
                upstreamHits.add(kind)
                val script = "<script>fetch('/executed?kind=$kind')</script>"
                val body = if (kind == "multipart") {
                    "--example\r\nContent-Type: text/html\r\n\r\n$script\r\n--example--\r\n"
                } else script
                exchange.responseHeaders.add(HttpHeaders.ContentType, mediaTypes.getValue(kind))
                val bytes = body.toByteArray()
                exchange.sendResponseHeaders(200, bytes.size.toLong())
                exchange.responseBody.use { it.write(bytes) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = proxyConfiguration("http://127.0.0.1:${upstream.address.port}/api").apply {
            security { enableProxyFetchMetadataProtection = false }
        }
        val session = authenticatedSession()
        val bff = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                    serializer = sessionSerializer(session)
                }
            }
            routing {
                get("/probe") {
                    call.response.cookies.append("KBFF_SESSION", "integration-session", path = "/")
                    val paths = (listOf("/control-active") + mediaTypes.keys.map { "/api/$it" })
                        .joinToString(",") { "'$it'" }
                    call.respondText(
                        """<body>starting<script>
                            for (const path of [$paths]) {
                                const frame = document.createElement('iframe');
                                frame.src = path; document.body.appendChild(frame);
                            }
                            setTimeout(() => { document.body.textContent = 'complete'; }, 3000);
                        </script></body>""".trimIndent(),
                        ContentType.Text.Html
                    )
                }
                get("/control-active") {
                    call.respondText("<script>fetch('/executed?kind=control')</script>", ContentType.Text.Html)
                }
                get("/executed") {
                    executed.add(call.request.queryParameters["kind"].orEmpty())
                    call.respond(HttpStatusCode.NoContent)
                }
                kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
            }
        }.start(wait = false)
        val browserDirectory = Files.createTempDirectory(Path.of("build"), "kbff-chrome-")
        try {
            val preferences = browserDirectory.resolve("Default/Preferences")
            Files.createDirectories(preferences.parent)
            val downloadDirectory = browserDirectory.resolve("downloads").toAbsolutePath().toString()
            Files.writeString(preferences, """{"download":{"default_directory":"$downloadDirectory","prompt_for_download":false}}""")
            val port = bff.engine.resolvedConnectors().single().port
            val http = java.net.http.HttpClient.newHttpClient()
            mediaTypes.keys.forEach { kind ->
                val request = HttpRequest.newBuilder(URI("http://127.0.0.1:$port/api/$kind"))
                    .header("Cookie", "KBFF_SESSION=integration-session")
                    .GET()
                    .build()
                val response = http.send(request, HttpResponse.BodyHandlers.ofString())
                assertEquals(200, response.statusCode())
                assertEquals("application/octet-stream", response.headers().firstValue("Content-Type").orElse(null))
                assertEquals("attachment", response.headers().firstValue("Content-Disposition").orElse(null))
                assertTrue(response.headers().allValues("Content-Security-Policy").any { it.contains("sandbox") })
            }
            upstreamHits.clear()
            val output = browserDirectory.resolve("chrome.log")
            val process = ProcessBuilder(
                chrome.toString(), "--headless=new", "--disable-gpu", "--disable-background-networking",
                "--no-first-run", "--no-default-browser-check", "--user-data-dir=${browserDirectory.toAbsolutePath()}",
                "--virtual-time-budget=7000", "--dump-dom", "http://127.0.0.1:$port/probe"
            ).redirectErrorStream(true).redirectOutput(output.toFile()).start()
            assertTrue(process.waitFor(40, TimeUnit.SECONDS), "Chrome did not finish")
            assertEquals(0, process.exitValue(), Files.readString(output))
            assertTrue(Files.readString(output).contains("complete"), "Browser probe did not complete")
            assertEquals(mediaTypes.keys, upstreamHits)
            assertTrue("control" in executed, "The active-content control did not execute")
            assertTrue(executed.none { it in mediaTypes.keys }, "Proxied content executed: $executed")
        } finally {
            bff.stop(0, 1000)
            suppliedClient.close()
            upstream.stop(0)
            Files.walk(browserDirectory).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    @Test
    fun `proxy does not follow https to http downgrade redirect`() = testApplication {
        val internalHits = AtomicReference(0)
        val internal = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            routing {
                get("/internal-target") {
                    internalHits.updateAndGet { it + 1 }
                    call.respondText("internal service reached")
                }
            }
        }.start(wait = false)
        val internalPort = internal.engine.resolvedConnectors().single().port
        val keystore = createTestKeystore()
        val keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keystore, TEST_KEYSTORE_PASSWORD.toCharArray())
        }
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(keyManagerFactory.keyManagers, null, null)
        }
        val redirectServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            httpsConfigurator = HttpsConfigurator(sslContext)
            createContext("/api/downgrade") { exchange ->
                exchange.responseHeaders.add(
                    HttpHeaders.Location,
                    "http://127.0.0.1:$internalPort/internal-target"
                )
                exchange.sendResponseHeaders(HttpStatusCode.Found.value, -1)
                exchange.close()
            }
            start()
        }
        val trustManager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(keystore)
        }.trustManagers.filterIsInstance<X509TrustManager>().single()
        val suppliedClient = HttpClient(CIO) {
            followRedirects = true
            engine {
                https {
                    this.trustManager = trustManager
                }
            }
        }
        val configuration = proxyConfiguration("https://127.0.0.1:${redirectServer.address.port}/api")
        val session = authenticatedSession()

        try {
            application {
                install(Sessions) {
                    cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                        serializer = sessionSerializer(session)
                    }
                }
                routing {
                    kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
                }
            }

            val redirectDisabledClient = createClient { followRedirects = false }
            val response = redirectDisabledClient.get("/api/downgrade") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }

            assertEquals(HttpStatusCode.Found, response.status)
            assertEquals(0, internalHits.get())
        } finally {
            suppliedClient.close()
            redirectServer.stop(0)
            internal.stop(0, 1000)
        }
    }

    @Test
    fun `netty proxy enforces request size limits on content-length, chunked, and concurrent uploads`() = runBlocking {
        val maxRequestBytes = 64 * 1024L
        val uploadHits = AtomicInteger(0)
        val uploadBytes = AtomicLong(0)
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/upload") { exchange ->
                val body = exchange.requestBody.use { it.readBytes() }
                uploadHits.incrementAndGet()
                uploadBytes.addAndGet(body.size.toLong())
                val response = "uploaded:${body.size}".toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            createContext("/api/ping") { exchange ->
                val response = "pong".toByteArray()
                exchange.sendResponseHeaders(HttpStatusCode.OK.value, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val testClient = HttpClient(CIO)
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            proxy {
                endpoint("/api", "http://127.0.0.1:${upstream.address.port}/api", safeMethods = setOf("GET", "HEAD", "OPTIONS"))
                this.maxRequestBytes = maxRequestBytes
                maxConcurrentRequests = 10
                maxConcurrentRequestsPerSession = 10
            }
            security {
                enableCsrf = false
            }
        }
        val session = authenticatedSession()
        val bff = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                    serializer = sessionSerializer(session)
                }
            }
            routing {
                kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
            }
        }.start(wait = false)

        try {
            val port = bff.engine.resolvedConnectors().single().port
            val exactPayload = ByteArray(maxRequestBytes.toInt()) { (it % 251).toByte() }
            val oversizedPayload = ByteArray((maxRequestBytes + 4096).toInt()) { (it % 251).toByte() }
            val nearLimitPayload = ByteArray((maxRequestBytes - 4096).toInt()) { (it % 251).toByte() }

            val exactResponse = testClient.post("http://127.0.0.1:$port/api/upload") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                setBody(exactPayload)
            }
            assertEquals(HttpStatusCode.OK, exactResponse.status)
            assertEquals("uploaded:${exactPayload.size}", exactResponse.bodyAsText())
            assertEquals(1, uploadHits.get())
            assertEquals(exactPayload.size.toLong(), uploadBytes.get())

            val oversizedContentLengthResponse = testClient.post("http://127.0.0.1:$port/api/upload") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                setBody(oversizedPayload)
            }
            assertEquals(HttpStatusCode.PayloadTooLarge, oversizedContentLengthResponse.status)
            assertEquals(1, uploadHits.get())
            assertEquals(exactPayload.size.toLong(), uploadBytes.get())

            val oversizedChunkedResponse = testClient.post("http://127.0.0.1:$port/api/upload") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                setBody(object : OutgoingContent.WriteChannelContent() {
                    override val contentType: ContentType = ContentType.Application.OctetStream
                    override val contentLength: Long? = null

                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeFully(oversizedPayload)
                    }
                })
            }
            assertEquals(HttpStatusCode.PayloadTooLarge, oversizedChunkedResponse.status)
            assertEquals(1, uploadHits.get())
            assertEquals(exactPayload.size.toLong(), uploadBytes.get())

            val concurrentStatuses = coroutineScope {
                (1..10).map {
                    async {
                        testClient.post("http://127.0.0.1:$port/api/upload") {
                            header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
                            setBody(nearLimitPayload)
                        }.status
                    }
                }.awaitAll()
            }
            assertTrue(concurrentStatuses.all { it == HttpStatusCode.OK }, "Unexpected statuses: $concurrentStatuses")
            assertEquals(11, uploadHits.get())
            assertEquals(exactPayload.size.toLong() + 10L * nearLimitPayload.size.toLong(), uploadBytes.get())

            val pingResponse = testClient.get("http://127.0.0.1:$port/api/ping") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.OK, pingResponse.status)
            assertEquals("pong", pingResponse.bodyAsText())
        } finally {
            bff.stop(0, 1000)
            testClient.close()
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `netty proxy rejects raw lowercase get and head HTTP 1_1 requests with body and sends zero upstream hits`() = runBlocking {
        val upstreamHits = AtomicInteger(0)
        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/items") { exchange ->
                upstreamHits.incrementAndGet()
                val response = "unexpected".toByteArray()
                exchange.sendResponseHeaders(200, response.size.toLong())
                exchange.responseBody.use { it.write(response) }
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            proxy {
                endpoint(
                    path = "/api",
                    targetUrl = "http://127.0.0.1:${upstream.address.port}/api",
                    safeMethods = setOf("GET", "HEAD"),
                    allowedMethods = setOf("GET", "HEAD")
                )
            }
            security { enableCsrf = false }
        }
        val session = authenticatedSession()
        val bff = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                    serializer = sessionSerializer(session)
                }
            }
            routing {
                kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>())
            }
        }.start(wait = false)

        try {
            val port = bff.engine.resolvedConnectors().single().port
            val jsonBody = """{"smuggled":true}"""
            listOf("get", "head").forEach { methodToken ->
                java.net.Socket("127.0.0.1", port).use { socket ->
                    socket.soTimeout = 5_000
                    val rawRequest = buildString {
                        append("$methodToken /api/items HTTP/1.1\r\n")
                        append("Host: 127.0.0.1:$port\r\n")
                        append("Cookie: KBFF_SESSION=integration-session\r\n")
                        append("Content-Type: application/json\r\n")
                        append("Content-Length: ${jsonBody.toByteArray().size}\r\n")
                        append("Connection: close\r\n\r\n")
                        append(jsonBody)
                    }
                    socket.getOutputStream().write(rawRequest.toByteArray(Charsets.UTF_8))
                    socket.getOutputStream().flush()
                    val statusLine = socket.getInputStream().bufferedReader().readLine().orEmpty()
                    assertTrue(
                        statusLine.contains(" 400 ") || statusLine.contains(" 405 "),
                        "Expected 400 or 405 for raw '$methodToken', got '$statusLine'"
                    )
                }
            }
            assertEquals(0, upstreamHits.get())
        } finally {
            bff.stop(0, 1000)
            suppliedClient.close()
            upstream.stop(0)
        }
    }

    @Test
    fun `netty proxy handles upstream 204 DELETE 205 304 ETag and rejects 101 Switching Protocols cleanly`() = runBlocking {
        val rawUpgradeUpstream = java.net.ServerSocket(0, 10, java.net.InetAddress.getByName("127.0.0.1"))
        val upgradeThread = Thread {
            while (!rawUpgradeUpstream.isClosed) {
                val accepted = try {
                    rawUpgradeUpstream.accept()
                } catch (_: Exception) {
                    break
                }
                accepted.use { sock ->
                    val reader = sock.getInputStream().bufferedReader()
                    while (reader.readLine()?.isNotEmpty() == true) {
                        // drain request headers
                    }
                    sock.getOutputStream().write(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".toByteArray()
                    )
                    sock.getOutputStream().flush()
                }
            }
        }.apply { isDaemon = true; start() }

        val upstream = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/delete-item") { exchange ->
                exchange.sendResponseHeaders(204, -1)
                exchange.close()
            }
            createContext("/api/reset-view") { exchange ->
                exchange.sendResponseHeaders(205, -1)
                exchange.close()
            }
            createContext("/api/not-modified") { exchange ->
                exchange.responseHeaders.add("ETag", "\"etag-304\"")
                exchange.sendResponseHeaders(304, -1)
                exchange.close()
            }
            start()
        }
        val suppliedClient = HttpClient(CIO)
        val testClient = HttpClient(CIO) { followRedirects = false }
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            proxy {
                endpoint("/api", "http://127.0.0.1:${upstream.address.port}/api")
                endpoint("/ws", "http://127.0.0.1:${rawUpgradeUpstream.localPort}/ws")
            }
            security { enableCsrf = false }
        }
        val session = authenticatedSession()
        val bff = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", StaticSessionStorage) {
                    serializer = sessionSerializer(session)
                }
            }
            routing { kbffProxyRoutes(configuration, suppliedClient, mockk<OidcService>()) }
        }.start(wait = false)

        try {
            val port = bff.engine.resolvedConnectors().single().port

            val deleteRes = testClient.delete("http://127.0.0.1:$port/api/delete-item") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.NoContent, deleteRes.status)
            assertEquals(null, deleteRes.headers[HttpHeaders.ContentType])
            assertEquals(null, deleteRes.headers[HttpHeaders.ContentDisposition])
            assertEquals("", deleteRes.bodyAsText())

            val resetRes = testClient.post("http://127.0.0.1:$port/api/reset-view") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.ResetContent, resetRes.status)
            assertEquals(null, resetRes.headers[HttpHeaders.ContentType])
            assertEquals(null, resetRes.headers[HttpHeaders.ContentDisposition])

            val notModifiedRes = testClient.get("http://127.0.0.1:$port/api/not-modified") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.NotModified, notModifiedRes.status)
            assertEquals("\"etag-304\"", notModifiedRes.headers[HttpHeaders.ETag])
            assertEquals(null, notModifiedRes.headers[HttpHeaders.ContentType])
            assertEquals(null, notModifiedRes.headers[HttpHeaders.ContentDisposition])

            val upgradeRes = testClient.get("http://127.0.0.1:$port/ws/chat") {
                header(HttpHeaders.Cookie, "KBFF_SESSION=integration-session")
            }
            assertEquals(HttpStatusCode.BadGateway, upgradeRes.status)
        } finally {
            bff.stop(0, 1000)
            testClient.close()
            suppliedClient.close()
            upstream.stop(0)
            rawUpgradeUpstream.close()
            upgradeThread.join(1_000)
        }
    }

    private fun proxyConfiguration(targetUrl: String) = KbffConfiguration().apply {
        environment(isProduction = false)
        proxy {
            endpoint("/api", targetUrl, safeMethods = setOf("GET", "HEAD", "OPTIONS"))
        }
        security {
            enableCsrf = false
        }
    }

    private fun authenticatedSession(): KbffSession {
        val now = System.currentTimeMillis()
        return KbffSession(
            sessionId = "integration-session",
            accessToken = "session-access-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
    }

    private fun sessionSerializer(session: KbffSession) = object : SessionSerializer<KbffSession> {
        override fun deserialize(text: String): KbffSession = session

        override fun serialize(session: KbffSession): String = "integration-session"
    }

    private fun createTestKeystore(): KeyStore {
        val tempRoot = Path.of("build", "tmp")
        Files.createDirectories(tempRoot)
        val tempDirectory = Files.createTempDirectory(tempRoot, "kbff-test-keystore-")
        val keystorePath = tempDirectory.resolve("test-keystore.p12")
        val keytool = if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
            "keytool.exe"
        } else {
            "keytool"
        }

        try {
            val process = ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", keytool).toString(),
                "-genkeypair",
                "-alias",
                "kbff-test",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "3650",
                "-storetype",
                "PKCS12",
                "-keystore",
                keystorePath.toString(),
                "-storepass",
                TEST_KEYSTORE_PASSWORD,
                "-keypass",
                TEST_KEYSTORE_PASSWORD,
                "-dname",
                "CN=localhost",
                "-ext",
                "SAN=dns:localhost,ip:127.0.0.1",
                "-noprompt"
            ).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            check(process.waitFor() == 0) { "Could not create test TLS keystore: $output" }

            return KeyStore.getInstance("PKCS12").apply {
                Files.newInputStream(keystorePath).use { input ->
                    load(input, TEST_KEYSTORE_PASSWORD.toCharArray())
                }
            }
        } finally {
            Files.deleteIfExists(keystorePath)
            Files.deleteIfExists(tempDirectory)
        }
    }

    private companion object {
        const val TEST_KEYSTORE_PASSWORD = "changeit"
    }
}