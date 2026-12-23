package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.sun.net.httpserver.HttpServer
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.sessions.Sessions
import io.ktor.server.sessions.cookie
import io.ktor.server.sessions.sessions
import io.ktor.server.sessions.set
import io.mockk.mockk
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.assertTrue

class KbffProxyCancellationIntegrationTest {
    @Test
    fun `client disconnect cancels streaming upstream response`() = runBlocking {
        val upstreamCancelled = AtomicBoolean(false)
        val upstreamServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/api/stream") { exchange ->
                try {
                    exchange.responseHeaders.add("Content-Type", ContentType.Application.OctetStream.toString())
                    exchange.sendResponseHeaders(200, 0)
                    exchange.responseBody.use { body ->
                        while (true) {
                            body.write(ByteArray(8 * 1024))
                            body.flush()
                            Thread.sleep(1)
                        }
                    }
                } catch (_: IOException) {
                    upstreamCancelled.set(true)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } finally {
                    exchange.close()
                }
            }
            start()
        }
        val upstreamPort = upstreamServer.address.port
        val proxyClient = HttpClient(CIO)
        val storage = InMemoryKbffSessionStorage()
        val now = System.currentTimeMillis()
        val session = KbffSession(
            sessionId = "disconnect-session",
            accessToken = "access-token",
            expiresAt = now + 60_000,
            createdAt = now,
            lastAccessedAt = now
        )
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            proxy {
                endpoint(
                    "/api",
                    "http://127.0.0.1:$upstreamPort/api",
                    safeMethods = setOf("GET", "HEAD", "OPTIONS")
                )
            }
            security { enableCsrf = false }
        }
        val server = embeddedServer(Netty, port = 0, host = "127.0.0.1") {
            install(Sessions) {
                cookie<KbffSession>("KBFF_SESSION", storage)
            }
            routing {
                get("/seed") {
                    call.sessions.set(session)
                    call.respondText("ok")
                }
                kbffProxyRoutes(configuration, proxyClient, mockk())
            }
        }
        val client = HttpClient(CIO)

        server.start(wait = false)
        try {
            val port = server.engine.resolvedConnectors().first().port
            val baseUrl = "http://127.0.0.1:$port"
            val cookie = client.get("$baseUrl/seed").headers[HttpHeaders.SetCookie]!!.substringBefore(";")
            val responseJob = async {
                client.prepareGet("$baseUrl/api/stream") {
                    header(HttpHeaders.Cookie, cookie)
                }.execute { response ->
                    response.bodyAsChannel().cancel(CancellationException("client disconnected"))
                }
            }

            withTimeout(3_000) { responseJob.await() }
            withTimeout(3_000) {
                while (!upstreamCancelled.get()) delay(10)
            }
            assertTrue(upstreamCancelled.get())
        } finally {
            client.close()
            server.stop(gracePeriodMillis = 0, timeoutMillis = 1_000)
            proxyClient.close()
            upstreamServer.stop(0)
        }
    }
}