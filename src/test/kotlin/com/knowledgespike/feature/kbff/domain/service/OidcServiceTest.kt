package com.knowledgespike.feature.kbff.domain.service

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.OidcClientAuthenticationMethod
import com.knowledgespike.feature.kbff.domain.model.OidcConfigurationBuilder
import com.knowledgespike.feature.kbff.domain.model.MetadataUnavailableError
import com.knowledgespike.feature.kbff.domain.util.loadCombinedTrustManager
import arrow.core.Either
import io.ktor.client.*
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.mock.*
import io.ktor.http.*
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Test
import ch.qos.logback.classic.Logger
import ch.qos.logback.core.read.ListAppender
import org.slf4j.LoggerFactory
import strikt.api.expectThat
import strikt.assertions.*
import strikt.assertions.hasLength
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.awaitAll
import java.io.IOException
import java.net.InetSocketAddress
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.X509TrustManager
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

class OidcServiceTest {

    @Test
    fun `injected CIO engine rejects IP literal OIDC endpoints`() =
        withPrivateCaServer { server, caPath, _ ->
            val discoveryRequests = AtomicLong()
            server.createContext("/.well-known/openid-configuration") { exchange ->
                discoveryRequests.incrementAndGet()
                val authority = "https://${exchange.requestHeaders.getFirst("Host")}"
                val body = """
                    {
                      "issuer": "$authority",
                      "authorization_endpoint": "$authority/authorize",
                      "token_endpoint": "$authority/token",
                      "jwks_uri": "$authority/jwks",
                      "response_types_supported": ["code"],
                      "subject_types_supported": ["public"],
                      "id_token_signing_alg_values_supported": ["RS256"]
                    }
                """.trimIndent().toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            listOf(
                Triple("localhost", true, true),
                Triple("localhost", false, false),
                Triple("127.0.0.1", true, false)
            ).forEach { [host, trustCa, expectedSuccess] ->
                val client = HttpClient(CIO) {
                    engine {
                        https {
                            if (trustCa) {
                                val delegate = loadCombinedTrustManager(caPath.toString())
                                // This exact-SAN check is limited to the fixed hosts in this test fixture.
                                trustManager = object : X509TrustManager {
                                    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                                        delegate.checkClientTrusted(chain, authType)
                                    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                                        delegate.checkServerTrusted(chain, authType)
                                        val expectedType = if (host == "127.0.0.1") 7 else 2
                                        if (chain?.firstOrNull()?.subjectAlternativeNames?.none {
                                                it[0] == expectedType && it[1] == host
                                            } != false
                                        ) throw CertificateException("Certificate does not match $host")
                                    }
                                    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
                                }
                            }
                        }
                    }
                }
                val configuration = KbffConfiguration().apply {
                    oidc {
                        authority = "https://$host:${server.address.port}"
                        clientId = "test-client"
                        clientSecret = "test-secret"
                        redirectUri = "https://app.example.com/callback"
                        sslCertificatePath = caPath.toString()
                        requestTimeoutMillis = 1_500
                    }
                }
                val service = OidcService(client, configuration)
                try {
                    val result = runBlocking { service.getAuthorizationUrl("state", "nonce", "challenge") }
                    assertEquals(expectedSuccess, result is Either.Right, "host=$host engine trusts CA=$trustCa: $result")
                } finally {
                    service.close()
                    client.close()
                }
            }

            val chainOnlyClient = HttpClient(CIO) {
                engine { https { trustManager = loadCombinedTrustManager(caPath.toString()) } }
            }
            val configuration = KbffConfiguration().apply {
                oidc {
                    authority = "https://127.0.0.1:${server.address.port}"
                    clientId = "test-client"
                    clientSecret = "test-secret"
                    redirectUri = "https://app.example.com/callback"
                    sslCertificatePath = caPath.toString()
                }
            }
            val service = OidcService(chainOnlyClient, configuration)
            try {
                val requestsBefore = discoveryRequests.get()
                val result = runBlocking { service.getAuthorizationUrl("state", "nonce", "challenge") }
                assertTrue(result is Either.Left, "IP-literal OIDC endpoints must fail closed")
                assertEquals(requestsBefore, discoveryRequests.get(), "IP-literal endpoints must not receive requests")
            } finally {
                service.close()
                chainOnlyClient.close()
            }
        }

    private val metadataResponse = """
        {
          "issuer": "https://auth.example.com",
          "authorization_endpoint": "https://auth.example.com/connect/authorize",
          "token_endpoint": "https://auth.example.com/connect/token",
          "userinfo_endpoint": "https://auth.example.com/connect/userinfo",
          "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
          "end_session_endpoint": "https://auth.example.com/connect/logout",
          "response_types_supported": ["code"],
          "subject_types_supported": ["public"],
          "id_token_signing_alg_values_supported": ["RS256"]
        }
    """.trimIndent()

    private val metadataWithParResponse = """
        {
          "issuer": "https://auth.example.com",
          "authorization_endpoint": "https://auth.example.com/connect/authorize",
          "token_endpoint": "https://auth.example.com/connect/token",
          "userinfo_endpoint": "https://auth.example.com/connect/userinfo",
          "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
          "end_session_endpoint": "https://auth.example.com/connect/logout",
          "pushed_authorization_request_endpoint": "https://auth.example.com/connect/par",
          "response_types_supported": ["code"],
          "subject_types_supported": ["public"],
          "id_token_signing_alg_values_supported": ["RS256"]
        }
    """.trimIndent()

    private fun refreshIdentityClaims(subject: String) = listOf(
        KbffClaim("iss", "https://auth.example.com"),
        KbffClaim("sub", subject),
        KbffClaim("aud", "test-client")
    )

    private fun createService(
        mockEngine: MockEngine,
        configure: OidcConfigurationBuilder.() -> Unit = {}
    ): OidcService {
        val client = HttpClient(mockEngine)
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/callback"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
                configure()
            }
        }
        return OidcService(client, config)
    }

    @Test
    fun `test random string generation`() {
        val service = createService(MockEngine { respondOk() })
        
        expectThat(service.generateState()).hasLength(43) // Base64 encoded 32 bytes
        expectThat(service.generateNonce()).hasLength(43)
        expectThat(service.generateCodeVerifier().length).isEqualTo(43)
    }

    @Test
    fun `test code challenge generation`() {
        val service = createService(MockEngine { respondOk() })
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        val challenge = service.generateCodeChallenge(verifier)

        expectThat(challenge).isEqualTo("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test
    fun `test authorization url construction`(): Unit = runBlocking {
        val service = createService(MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        })
        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        val url = when (result) {
            is Either.Left -> error("Expected authorization URL, got ${result.value.message}")
            is Either.Right -> result.value
        }
        
        val uri = Url(url)
        expectThat(uri.protocol).isEqualTo(URLProtocol.HTTPS)
        expectThat(uri.host).isEqualTo("auth.example.com")
        expectThat(uri.encodedPath).isEqualTo("/connect/authorize")
        expectThat(uri.parameters["state"]).isEqualTo("state123")
        expectThat(uri.parameters["nonce"]).isEqualTo("nonce456")
        expectThat(uri.parameters["code_challenge"]).isEqualTo("challenge789")
        expectThat(uri.parameters["client_id"]).isEqualTo("test-client")
    }

    @Test
    fun `provider changes cannot send new credentials to cached old token endpoint`() = runBlocking {
        val credentials = java.util.Collections.synchronizedList(mutableListOf<String>())
        val client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" ->
                    respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> {
                    credentials.add(request.headers[HttpHeaders.Authorization].orEmpty())
                    respond(
                        """{"access_token":"access","token_type":"Bearer","expires_in":3600}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "old-client"
                clientSecret = "old-secret"
                redirectUri = "https://app.example.com/callback"
            }
        }
        val service = OidcService(client, config)
        try {
            assertTrue(service.getAuthorizationUrl("state", "nonce", "challenge") is Either.Right)
            config.oidc {
                authority = "https://other.example.com"
                clientId = "new-client"
                clientSecret = "new-secret"
                redirectUri = "https://app.example.com/callback"
            }
            val requests = List(10) { async { service.refreshTokensWithoutSessionValidation("refresh-token") } }
            requests.forEach { assertTrue(it.await() is Either.Right) }
            val expected = java.util.Base64.getEncoder().encodeToString("old-client:old-secret".toByteArray())
            assertEquals(List(10) { "Basic $expected" }, credentials.toList())
        } finally {
            service.close()
            client.close()
        }
    }

    @Test
    fun `test logout url construction`(): Unit = runBlocking {
        expectThat(com.knowledgespike.feature.kbff.domain.model.OidcConfiguration().includeIdTokenHintInLogout).isFalse()
        val service = createService(MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        })
        val result = service.getLogoutUrl("id-token-123")
        val url = when (result) {
            is Either.Left -> error("Expected logout URL, got ${result.value.message}")
            is Either.Right -> result.value
        }

        val uri = Url(url!!)
        expectThat(uri.encodedPath).isEqualTo("/connect/logout")
        expectThat(uri.parameters["id_token_hint"]).isNull()
        expectThat(uri.parameters["client_id"]).isEqualTo("test-client")
        expectThat(uri.parameters["post_logout_redirect_uri"]).isEqualTo("https://app.example.com/logout-callback")
    }

    @Test
    fun `logout url includes id_token_hint when explicitly opted in`(): Unit = runBlocking {
        val mockEngine = MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        }
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/callback"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
                includeIdTokenHintInLogout = true
            }
        }
        val service = OidcService(HttpClient(mockEngine), config)
        val result = service.getLogoutUrl("id-token-123")
        val url = when (result) {
            is Either.Left -> error("Expected logout URL, got ${result.value.message}")
            is Either.Right -> result.value
        }

        val uri = Url(url!!)
        expectThat(uri.encodedPath).isEqualTo("/connect/logout")
        expectThat(uri.parameters["id_token_hint"]).isEqualTo("id-token-123")
        expectThat(uri.parameters["post_logout_redirect_uri"]).isEqualTo("https://app.example.com/logout-callback")
    }

    @Test
    fun `test authorization url fails when oidc discovery returns non json body`(): Unit = runBlocking {
        val service = createService(MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond("<html>not json</html>", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "text/html"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        val error = when (result) {
            is Either.Left -> result.value
            is Either.Right -> error("Expected an OIDC metadata error")
        }

        expectThat(error).isA<MetadataUnavailableError>()
        expectThat(error.message).contains("Failed to parse OIDC metadata")
    }

    @Test
    fun `code exchange rejects a response without an ID token`(): Unit = runBlocking {
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> {
                    expectThat(request.method).isEqualTo(HttpMethod.Post)
                    val responseHeaders = headersOf("Content-Type", "application/json")
                    val content = buildJsonObject {
                        put("access_token", "access-123")
                        put("token_type", "Bearer")
                        put("refresh_token", "refresh-123")
                        put("expires_in", 3600)
                    }.toString()
                    respond(content, HttpStatusCode.OK, responseHeaders)
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        
        val service = createService(mockEngine)
        val result = service.exchangeCodeForTokens(
            "code123",
            service.generateCodeVerifier(),
            KbffSession(sessionId = "login-session", nonce = "expected-nonce")
        )
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `test refresh tokens`(): Unit = runBlocking {
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> {
                    val responseHeaders = headersOf("Content-Type", "application/json")
                    val content = buildJsonObject {
                        put("access_token", "new-access-123")
                        put("token_type", "Bearer")
                        put("refresh_token", "new-refresh-123")
                        put("expires_in", 3600)
                    }.toString()

                    respond(content, HttpStatusCode.OK, responseHeaders)
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        
        val service = createService(mockEngine)
        val sessionResult = service.refreshTokensWithoutSessionValidation("old-refresh-token")
        val session = when (sessionResult) {
            is Either.Left -> error("Expected refreshed session, got ${sessionResult.value.message}")
            is Either.Right -> sessionResult.value
        }

        expectThat(session).and {
            get { accessToken }.isEqualTo("new-access-123")
            get { refreshToken }.isEqualTo("new-refresh-123")
        }
    }

    @Test
    fun `refresh without replacement ID token rejects stale UserInfo roles`() = runBlocking {
        val tokenRequests = AtomicInteger()
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    tokenRequests.incrementAndGet()
                    respond(
                        buildJsonObject {
                            put("access_token", "new-access")
                            put("token_type", "Bearer")
                            put("refresh_token", "new-refresh")
                            put("expires_in", 3600)
                        }.toString(),
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                "/connect/userinfo" -> {
                    assertEquals("Bearer new-access", request.headers[HttpHeaders.Authorization])
                    respond(
                        """{"sub":"user123","roles":["user"]}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val previousSession = KbffSession(
            sessionId = "refresh-session",
            refreshToken = "old-refresh",
            claims = refreshIdentityClaims("user123") + KbffClaim("roles", "admin"),
            userInfoClaims = listOf(KbffClaim("sub", "user123"), KbffClaim("roles", "admin"))
        )
        val result = createService(mockEngine).refreshTokens("old-refresh", previousSession)
        assertTrue(result is Either.Left<*>)
        assertEquals(
            "Token refresh response did not contain an ID token; reauthentication is required",
            (result as Either.Left).value.message
        )
        assertEquals(1, tokenRequests.get(), "The refresh regression must reach the token endpoint")
    }

    @Test
    fun `refresh without replacement ID token rejects before checking UserInfo subject`() = runBlocking {
        val tokenRequests = AtomicInteger()
        val userInfoRequests = AtomicInteger()
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    tokenRequests.incrementAndGet()
                    respond(
                        buildJsonObject {
                            put("access_token", "new-access")
                            put("token_type", "Bearer")
                            put("refresh_token", "new-refresh")
                            put("expires_in", 3600)
                        }.toString(),
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                "/connect/userinfo" -> {
                    userInfoRequests.incrementAndGet()
                    respond(
                        """{"sub":"different-user","roles":["admin"]}""",
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val previousSession = KbffSession(
            sessionId = "refresh-session",
            refreshToken = "old-refresh",
            claims = refreshIdentityClaims("user123"),
            userInfoClaims = listOf(KbffClaim("roles", "admin"))
        )

        val result = createService(mockEngine).refreshTokens("old-refresh", previousSession)
        assertTrue(result is Either.Left<*>)
        assertEquals(
            "Token refresh response did not contain an ID token; reauthentication is required",
            (result as Either.Left).value.message
        )
        assertEquals(1, tokenRequests.get(), "The refresh regression must reach the token endpoint")
        assertEquals(0, userInfoRequests.get(), "A missing ID token must fail before UserInfo is queried")
    }

    @Test
    fun `refresh without replacement ID token rejects before relying on unavailable UserInfo`() = runBlocking {
        val tokenRequests = AtomicInteger()
        val userInfoRequests = AtomicInteger()
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    tokenRequests.incrementAndGet()
                    respond(
                        buildJsonObject {
                            put("access_token", "new-access")
                            put("token_type", "Bearer")
                            put("refresh_token", "new-refresh")
                            put("expires_in", 3600)
                        }.toString(),
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                "/connect/userinfo" -> {
                    userInfoRequests.incrementAndGet()
                    respondError(HttpStatusCode.ServiceUnavailable)
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val previousSession = KbffSession(
            sessionId = "refresh-session",
            refreshToken = "old-refresh",
            claims = refreshIdentityClaims("user123"),
            userInfoClaims = listOf(KbffClaim("roles", "admin"))
        )

        val result = createService(mockEngine).refreshTokens("old-refresh", previousSession)
        assertTrue(result is Either.Left<*>)
        assertEquals(
            "Token refresh response did not contain an ID token; reauthentication is required",
            (result as Either.Left).value.message
        )
        assertEquals(1, tokenRequests.get(), "The refresh regression must reach the token endpoint")
        assertEquals(0, userInfoRequests.get(), "A missing ID token must fail before UserInfo is queried")
    }

    @Test
    fun `OIDC token requests stop at the configured total deadline`() = runBlocking {
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    delay(1_000.milliseconds)
                    respond("{}", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }) {
            requestTimeoutMillis = 50
        }
        val startedAt = System.nanoTime()

        val result = service.exchangeCodeForTokens(
            "authorization-code",
            "code-verifier",
            KbffSession(sessionId = "login-session", nonce = "expected-nonce")
        )
        val elapsedMillis = (System.nanoTime() - startedAt) / 1_000_000

        assertTrue(result is Either.Left<*>)
        assertTrue(elapsedMillis < 500, "Expected the request deadline to stop the delayed token request")
    }

    @Test
    fun `test authorization url uses request_uri when PAR is supported`(): Unit = runBlocking {
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/par" -> {
                    val responseHeaders = headersOf("Content-Type", "application/json")
                    val content = buildJsonObject {
                        put("request_uri", "urn:ietf:params:oauth:request_uri:test123")
                        put("expires_in", 90)
                    }.toString()
                    respond(content, HttpStatusCode.Created, responseHeaders)
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        val url = when (result) {
            is Either.Left -> error("Expected PAR authorization URL, got ${result.value.message}")
            is Either.Right -> result.value
        }
        val uri = Url(url)

        expectThat(uri.parameters["request_uri"]).isEqualTo("urn:ietf:params:oauth:request_uri:test123")
        expectThat(uri.parameters["client_id"]).isEqualTo("test-client")
    }

    @Test
    fun `test token exchange does not use client secret when not configured`(): Unit = runBlocking {
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> {
                    val authorizationHeader = request.headers[HttpHeaders.Authorization]
                    expectThat(authorizationHeader == null || authorizationHeader.isBlank()).isEqualTo(true)
                    val responseHeaders = headersOf("Content-Type", "application/json")
                    val content = buildJsonObject {
                        put("access_token", "access-123")
                        put("token_type", "Bearer")
                        put("refresh_token", "refresh-123")
                        put("expires_in", 3600)
                    }.toString()
                    respond(content, HttpStatusCode.OK, responseHeaders)
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }

        val client = HttpClient(mockEngine)
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = ""
                clientAuthenticationMethod = OidcClientAuthenticationMethod.NONE
                redirectUri = "https://app.example.com/callback"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
            }
        }

        val service = OidcService(client, config)
        val sessionResult = service.exchangeCodeForTokens(
            "code123",
            service.generateCodeVerifier(),
            KbffSession(sessionId = "login-session", nonce = "expected-nonce")
        )
        assertTrue(sessionResult is Either.Left<*>)
    }

    @Test
    fun `explicit public-client configuration is used without a client secret`(): Unit = runBlocking {
        var tokenRequestCount = 0
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    tokenRequestCount += 1
                    expectThat(request.headers[HttpHeaders.Authorization]).isEqualTo(null)
                    respond(
                        buildJsonObject {
                            put("access_token", "access-token")
                            put("token_type", "Bearer")
                            put("expires_in", 3600)
                        }.toString(),
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }

                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientAuthenticationMethod = OidcClientAuthenticationMethod.NONE
                redirectUri = "https://app.example.com/callback"
            }
        }
        val service = OidcService(HttpClient(mockEngine), config)

        val result = service.exchangeCodeForTokens(
            "code123",
            service.generateCodeVerifier(),
            KbffSession(sessionId = "login-session", nonce = "expected-nonce")
        )

        expectThat(tokenRequestCount).isEqualTo(1)
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `provider error details are not written to logs`(): Unit = runBlocking {
        val secretDetail = "provider-error-secret-sentinel"
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> respond(
                    """{"error":"invalid_client","error_description":"$secretDetail"}""",
                    HttpStatusCode.Unauthorized,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val service = createService(mockEngine)
        val logger = LoggerFactory.getLogger(OidcService::class.java) as Logger
        val logAppender = ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>().apply { start() }
        logger.addAppender(logAppender)

        try {
            service.exchangeCodeForTokens(
                "code123",
                service.generateCodeVerifier(),
                KbffSession(sessionId = "login-session", nonce = "nonce")
            )
        } finally {
            logger.detachAppender(logAppender)
        }

        assertTrue(logAppender.list.none { it.formattedMessage.contains(secretDetail) })
    }

    @Test
    fun `confidential token exchange does not retry as a public client`(): Unit = runBlocking {
        var tokenRequestCount = 0
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> {
                    tokenRequestCount += 1
                    if (tokenRequestCount == 1) {
                        expectThat(request.headers[HttpHeaders.Authorization]).isNotNull()
                        respond(
                            "{\"error\":\"invalid_client\"}",
                            HttpStatusCode.Unauthorized,
                            headersOf(HttpHeaders.ContentType, "application/json")
                        )
                    } else {
                        expectThat(request.headers[HttpHeaders.Authorization] ?: "").isEqualTo("")
                        respond(
                            buildJsonObject {
                                put("access_token", "access-123")
                                put("token_type", "Bearer")
                                put("refresh_token", "refresh-123")
                                put("expires_in", 3600)
                            }.toString(),
                            HttpStatusCode.OK,
                            headersOf(HttpHeaders.ContentType, "application/json")
                        )
                    }
                }

                else -> respondError(HttpStatusCode.NotFound)
            }
        }

        val service = createService(mockEngine)
        val sessionResult = service.exchangeCodeForTokens(
            "code123",
            service.generateCodeVerifier(),
            KbffSession(sessionId = "login-session", nonce = "expected-nonce")
        )

        expectThat(tokenRequestCount).isEqualTo(1)
        assertTrue(sessionResult is Either.Left<*>)
    }

    @Test
    fun `confidential refresh does not retry without authentication`(): Unit = runBlocking {
        var tokenRequestCount = 0
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    tokenRequestCount += 1
                    expectThat(request.headers[HttpHeaders.Authorization]).isNotNull()
                    respond(
                        "{\"error\":\"invalid_client\"}",
                        HttpStatusCode.Unauthorized,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }

                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val service = createService(mockEngine)
        val result = service.refreshTokens(
            "refresh-token",
            KbffSession(
                sessionId = "refresh-session", refreshToken = "refresh-token",
                claims = listOf(
                    KbffClaim("iss", "https://auth.example.com"),
                    KbffClaim("sub", "user123"),
                    KbffClaim("aud", "test-client")
                )
            )
        )

        expectThat(tokenRequestCount).isEqualTo(1)
        assertTrue(result is Either.Left<*>)
    }
    @Test
    fun `test getUserInfoClaims returns claims`(): Unit = runBlocking {
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> {
                    respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                }
                "/connect/userinfo" -> {
                    val authHeader = request.headers[HttpHeaders.Authorization]
                    if (authHeader == "Bearer access-token") {
                        val response = buildJsonObject {
                            put("sub", "user123")
                            put("given_name", "John")
                            put("family_name", "Doe")
                            put("roles", kotlinx.serialization.json.buildJsonArray {
                                add(kotlinx.serialization.json.JsonPrimitive("admin"))
                                add(kotlinx.serialization.json.JsonPrimitive("user"))
                            })
                        }.toString()
                        respond(response, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                    } else {
                        respondError(HttpStatusCode.Unauthorized)
                    }
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }

        val service = createService(mockEngine)
        val result = service.getUserInfoClaims("access-token", "user123")
        
        val claims = when (result) {
            is Either.Left -> error("Expected claims, got ${result.value.message}")
            is Either.Right -> result.value
        }

        expectThat(claims).hasSize(5)
        expectThat(claims.find { it.type == "given_name" }?.value).isEqualTo("John")
        expectThat(claims.find { it.type == "family_name" }?.value).isEqualTo("Doe")
        expectThat(claims.filter { it.type == "roles" }).hasSize(2)
    }

    @Test
    fun `userinfo requires a nonblank validated expected subject`() = runBlocking {
        var requests = 0
        val service = createService(MockEngine { request ->
            requests += 1
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" ->
                    respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/userinfo" ->
                    respond("""{"sub":"user123"}""", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        assertTrue(service.getUserInfoClaims("access-token") is Either.Left<*>)
        assertTrue(service.getUserInfoClaims("access-token", " ") is Either.Left<*>)
        assertEquals(0, requests)
    }

    @Test
    @Suppress("DEPRECATION")
    fun `test sslTrustAll in production should fail`() {
        val client = HttpClient(MockEngine { respondOk() })
        val config = KbffConfiguration().apply {
            oidc {
                sslTrustAll = true
            }
            environment(isProduction = true)
        }

        expectThat(kotlin.runCatching { OidcService(client, config) }.exceptionOrNull())
            .isNotNull()
            .isA<IllegalStateException>()
            .get { message }
            .isEqualTo("Security breach: sslTrustAll=true is strictly prohibited in production mode.")
    }

    @Test
    @Suppress("DEPRECATION")
    fun `test sslTrustAll fails fast even in non-production mode`() {
        val client = HttpClient(MockEngine { respondOk() })
        val config = KbffConfiguration().apply {
            oidc {
                sslTrustAll = true
            }
            environment(isProduction = false)
        }

        expectThat(kotlin.runCatching { OidcService(client, config) }.exceptionOrNull())
            .isNotNull()
            .isA<IllegalStateException>()
    }

    @Test
    @Suppress("DEPRECATION")
    fun `test production with sslTrustAll false should pass`() {
        val client = HttpClient(MockEngine { respondOk() })
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/signin-oidc"
                sslTrustAll = false
            }
            environment(isProduction = true)
        }

        // Should not throw
        OidcService(client, config)
    }

    @Test
    fun `basic auth encodes client id and secret per RFC 6749 section 2_3_1`(): Unit = runBlocking {
        val clientId = "client:id+1=2%3 é"
        val clientSecret = "sec:ret+4=5%6 ü"
        val expectedEncodedId = java.net.URLEncoder.encode(clientId, java.nio.charset.StandardCharsets.UTF_8)
        val expectedEncodedSecret = java.net.URLEncoder.encode(clientSecret, java.nio.charset.StandardCharsets.UTF_8)
        val expectedHeader = "Basic " + java.util.Base64.getEncoder()
            .encodeToString("$expectedEncodedId:$expectedEncodedSecret".toByteArray(java.nio.charset.StandardCharsets.UTF_8))

        val seenHeaders = mutableListOf<String?>()
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> {
                    seenHeaders.add(request.headers[HttpHeaders.Authorization])
                    respond(
                        """{"error":"invalid_client"}""",
                        HttpStatusCode.Unauthorized,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                "/connect/par" -> {
                    seenHeaders.add(request.headers[HttpHeaders.Authorization])
                    respond(
                        buildJsonObject {
                            put("request_uri", "urn:ietf:params:oauth:request_uri:encoded")
                            put("expires_in", 90)
                        }.toString(),
                        HttpStatusCode.Created,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                this.clientId = clientId
                this.clientSecret = clientSecret
                clientAuthenticationMethod = OidcClientAuthenticationMethod.CLIENT_SECRET_BASIC
                redirectUri = "https://app.example.com/callback"
            }
        }
        val service = OidcService(HttpClient(mockEngine), config)

        service.refreshTokensWithoutSessionValidation("refresh-token")
        service.getAuthorizationUrl("state123", "nonce456", "challenge789")

        expectThat(seenHeaders).containsExactly(expectedHeader, expectedHeader)
    }

    @Test
    fun `PAR uses CLIENT_SECRET_POST when configured`(): Unit = runBlocking {
        var authHeader: String? = "unexpected"
        var bodyText = ""
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/par" -> {
                    authHeader = request.headers[HttpHeaders.Authorization]
                    bodyText = request.body.toByteArray().decodeToString()
                    respond(
                        """{"request_uri":"urn:ietf:params:oauth:request_uri:post-test","expires_in":90}""",
                        HttpStatusCode.Created,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = "post-secret"
                clientAuthenticationMethod = OidcClientAuthenticationMethod.CLIENT_SECRET_POST
                redirectUri = "https://app.example.com/callback"
            }
        }
        val service = OidcService(HttpClient(mockEngine), config)

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        assertTrue(result is Either.Right<*>)
        expectThat(authHeader).isNull()
        val parsed = bodyText.parseUrlEncodedParameters()
        expectThat(parsed["client_id"]).isEqualTo("test-client")
        expectThat(parsed["client_secret"]).isEqualTo("post-secret")
    }

    @Test
    fun `PAR uses NONE client authentication without Basic header or secret`(): Unit = runBlocking {
        var authHeader: String? = "unexpected"
        var bodyText = ""
        val mockEngine = MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/par" -> {
                    authHeader = request.headers[HttpHeaders.Authorization]
                    bodyText = request.body.toByteArray().decodeToString()
                    respond(
                        """{"request_uri":"urn:ietf:params:oauth:request_uri:none-test","expires_in":90}""",
                        HttpStatusCode.Created,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                }
                else -> respondError(HttpStatusCode.NotFound)
            }
        }
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = "should-not-be-sent"
                clientAuthenticationMethod = OidcClientAuthenticationMethod.NONE
                redirectUri = "https://app.example.com/callback"
            }
        }
        val service = OidcService(HttpClient(mockEngine), config)

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        assertTrue(result is Either.Right<*>)
        expectThat(authHeader).isNull()
        val parsed = bodyText.parseUrlEncodedParameters()
        expectThat(parsed["client_id"]).isEqualTo("test-client")
        expectThat(parsed["client_secret"]).isNull()
    }

    @Test
    fun `PAR fails closed on non-2xx response instead of downgrading`(): Unit = runBlocking {
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/par" -> respondError(HttpStatusCode.BadGateway)
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `PAR rejects blank and malformed request_uri values`(): Unit = runBlocking {
        val invalidValues = listOf("", "   ", "not a uri", "no-scheme-only")
        for (invalid in invalidValues) {
            val service = createService(MockEngine { request ->
                when (request.url.encodedPath) {
                    "/.well-known/openid-configuration" -> respond(
                        metadataWithParResponse,
                        HttpStatusCode.OK,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                    "/connect/par" -> respond(
                        buildJsonObject { put("request_uri", invalid) }.toString(),
                        HttpStatusCode.Created,
                        headersOf(HttpHeaders.ContentType, "application/json")
                    )
                    else -> respondError(HttpStatusCode.NotFound)
                }
            })

            val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
            assertTrue(result is Either.Left<*>, "Expected PAR to reject request_uri='$invalid'")
        }
    }

    @Test
    fun `PAR propagates coroutine cancellation`(): Unit = runBlocking {
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/par" -> throw kotlinx.coroutines.CancellationException("cancelled")
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val caught = runCatching { service.getAuthorizationUrl("state123", "nonce456", "challenge789") }.exceptionOrNull()
        expectThat(caught).isA<kotlinx.coroutines.CancellationException>()
    }

    @Test
    fun `discovery rejects oversized response body`(): Unit = runBlocking {
        val oversized = "a".repeat(OidcService.MAX_OIDC_RESPONSE_BYTES + 1)
        val service = createService(MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond(oversized, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `discovery stops consuming an oversized streaming response at the configured limit`(): Unit = runBlocking {
        val totalBytes = 32 * 1024 * 1024
        val bytesWritten = AtomicLong(0)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newSingleThreadExecutor { runnable -> Thread(runnable).apply { isDaemon = true } }
        server.createContext("/.well-known/openid-configuration") { exchange ->
            exchange.sendResponseHeaders(200, 0)
            try {
                exchange.responseBody.use { output ->
                    val chunk = ByteArray(16 * 1024) { 'a'.code.toByte() }
                    repeat(totalBytes / chunk.size) {
                        output.write(chunk)
                        output.flush()
                        bytesWritten.addAndGet(chunk.size.toLong())
                    }
                }
            } catch (_: IOException) {
                // The client must close the streaming response when its configured limit is exceeded.
            }
        }
        server.start()
        val client = HttpClient(CIO)
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = "http://127.0.0.1:${server.address.port}"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "http://localhost:8080/callback"
                postLogoutRedirectUri = "http://localhost:8080/logout-callback"
            }
        }
        try {
            val service = OidcService(client, configuration)
            val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")

            assertTrue(result is Either.Left<*>)
            assertTrue(bytesWritten.get() < totalBytes.toLong())
            assertTrue(bytesWritten.get() >= OidcService.MAX_OIDC_RESPONSE_BYTES.toLong())
        } finally {
            client.close()
            server.stop(0)
        }
    }

    @Test
    fun `token endpoint stops consuming an oversized 500 error body at the configured limit`(): Unit = runBlocking {
        assertEndpointStopsConsumingOversizedErrorBody(
            endpointPath = "/connect/token",
            errorStatusCode = 500
        ) { service ->
            service.exchangeCodeForTokens(
                code = "code123",
                codeVerifier = service.generateCodeVerifier(),
                session = KbffSession(sessionId = "session123", nonce = "nonce456")
            )
        }
    }

    @Test
    fun `PAR endpoint stops consuming an oversized 400 error body at the configured limit`(): Unit = runBlocking {
        assertEndpointStopsConsumingOversizedErrorBody(
            endpointPath = "/connect/par",
            errorStatusCode = 400
        ) { service ->
            service.getAuthorizationUrl(
                state = "state123",
                nonce = "nonce456",
                codeChallenge = "challenge789"
            )
        }
    }

    @Test
    fun `UserInfo endpoint stops consuming an oversized 500 error body at the configured limit`(): Unit = runBlocking {
        assertEndpointStopsConsumingOversizedErrorBody(
            endpointPath = "/connect/userinfo",
            errorStatusCode = 500
        ) { service ->
            service.getUserInfoClaims(
                accessToken = "access-token-123",
                expectedSubject = "user-123"
            )
        }
    }

    private suspend fun assertEndpointStopsConsumingOversizedErrorBody(
        endpointPath: String,
        errorStatusCode: Int,
        invoke: suspend (OidcService) -> Either<*, *>
    ) {
        val totalBytes = 32 * 1024 * 1024
        val bytesWritten = AtomicLong(0)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val executor = Executors.newSingleThreadExecutor { runnable -> Thread(runnable).apply { isDaemon = true } }
        server.executor = executor
        val authority = "http://127.0.0.1:${server.address.port}"
        server.createContext("/.well-known/openid-configuration") { exchange ->
            val body = """
                {
                  "issuer": "$authority",
                  "authorization_endpoint": "$authority/connect/authorize",
                  "token_endpoint": "$authority/connect/token",
                  "userinfo_endpoint": "$authority/connect/userinfo",
                  "pushed_authorization_request_endpoint": "$authority/connect/par",
                  "jwks_uri": "$authority/jwks",
                  "response_types_supported": ["code"],
                  "subject_types_supported": ["public"],
                  "id_token_signing_alg_values_supported": ["RS256"]
                }
            """.trimIndent().toByteArray()
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        server.createContext(endpointPath) { exchange ->
            @Suppress("RETURN_VALUE_NOT_USED")
            exchange.requestBody.use { it.readBytes() }
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.sendResponseHeaders(errorStatusCode, 0)
            try {
                exchange.responseBody.use { output ->
                    val chunk = ByteArray(16 * 1024) { 'a'.code.toByte() }
                    repeat(totalBytes / chunk.size) {
                        output.write(chunk)
                        output.flush()
                        bytesWritten.addAndGet(chunk.size.toLong())
                    }
                }
            } catch (_: IOException) {
                // The client must close the streaming response when its configured limit is exceeded.
            }
        }
        server.start()
        val client = HttpClient(CIO)
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                this.authority = authority
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "http://localhost:8080/callback"
                postLogoutRedirectUri = "http://localhost:8080/logout-callback"
            }
        }
        val service = OidcService(client, configuration)
        try {
            val result = invoke(service)

            assertTrue(result is Either.Left<*>, "Expected $endpointPath oversized $errorStatusCode response to fail closed")
            assertTrue(
                bytesWritten.get() < totalBytes.toLong(),
                "Expected $endpointPath to stop reading before $totalBytes bytes, got ${bytesWritten.get()}"
            )
            assertTrue(
                bytesWritten.get() >= OidcService.MAX_OIDC_RESPONSE_BYTES.toLong(),
                "Expected $endpointPath to read up to the configured limit (${OidcService.MAX_OIDC_RESPONSE_BYTES}), got ${bytesWritten.get()}"
            )
        } finally {
            service.close()
            client.close()
            server.stop(0)
            executor.shutdownNow()
        }
    }

    @Test
    fun `token endpoint rejects oversized response body`(): Unit = runBlocking {
        val oversized = """{"access_token":"${"a".repeat(OidcService.MAX_OIDC_RESPONSE_BYTES + 1)}"}"""
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> respond(
                    oversized,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.refreshTokensWithoutSessionValidation("old-refresh")
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `PAR endpoint rejects oversized response body`(): Unit = runBlocking {
        val oversized = """{"request_uri":"urn:test:${"a".repeat(OidcService.MAX_OIDC_RESPONSE_BYTES + 1)}"}"""
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithParResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/par" -> respond(
                    oversized,
                    HttpStatusCode.Created,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getAuthorizationUrl("state123", "nonce456", "challenge789")
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `UserInfo rejects oversized response body`(): Unit = runBlocking {
        val oversized = """{"sub":"user1","pad":"${"a".repeat(OidcService.MAX_OIDC_RESPONSE_BYTES + 1)}"}"""
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/userinfo" -> respond(
                    oversized,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getUserInfoClaims("access-token", "user123")
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `clampTimeoutMillis clamps values outside Int range`() {
        expectThat(OidcService.clampTimeoutMillis(-5L)).isEqualTo(0)
        expectThat(OidcService.clampTimeoutMillis(5_000L)).isEqualTo(5_000)
        expectThat(OidcService.clampTimeoutMillis(Int.MAX_VALUE.toLong() + 100L)).isEqualTo(Int.MAX_VALUE)
    }

    @Test
    fun `concurrent discovery lookups on cold cache fetch metadata only once`(): Unit = runBlocking {
        val discoveryCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val service = createService(MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                discoveryCalls.incrementAndGet()
                delay(50.milliseconds)
                respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        })

        val results = kotlinx.coroutines.coroutineScope {
            (1..5).map { idx ->
                async(kotlinx.coroutines.Dispatchers.Default) {
                    service.getAuthorizationUrl("state$idx", "nonce$idx", "challenge$idx")
                }
            }.awaitAll()
        }

        expectThat(results.all { it is Either.Right<*> }).isTrue()
        expectThat(discoveryCalls.get()).isEqualTo(1)
    }

    @Test
    fun `UserInfo returns error on non-200 response`(): Unit = runBlocking {
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/userinfo" -> respondError(HttpStatusCode.InternalServerError)
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getUserInfoClaims("access-token", "user123")
        assertTrue(result is Either.Left<*>)
    }

    @Test
    fun `UserInfo ignores non-primitive elements in claim arrays`(): Unit = runBlocking {
        val userInfoBody = """{"sub":"user123","roles":["admin",{"nested":true},["inner"],"user"]}"""
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataResponse,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/userinfo" -> respond(
                    userInfoBody,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getUserInfoClaims("access-token", expectedSubject = "user123")
        val claims = when (result) {
            is Either.Left -> error("Expected claims, got ${result.value.message}")
            is Either.Right -> result.value
        }
        expectThat(claims.filter { it.type == "roles" }.map { it.value }).containsExactly("admin", "user")
    }

    @Test
    fun `logout url omits id_token_hint and sends client_id when configured off`(): Unit = runBlocking {
        val mockEngine = MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        }
        val config = KbffConfiguration().apply {
            oidc {
                authority = "https://auth.example.com"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/callback"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
                includeIdTokenHintInLogout = false
            }
        }
        val service = OidcService(HttpClient(mockEngine), config)
        val result = service.getLogoutUrl("id-token-123")
        val url = when (result) {
            is Either.Left -> error("Expected logout URL, got ${result.value.message}")
            is Either.Right -> result.value
        }

        val uri = Url(url!!)
        expectThat(uri.parameters["id_token_hint"]).isNull()
        expectThat(uri.parameters["client_id"]).isEqualTo("test-client")
        expectThat(uri.parameters["post_logout_redirect_uri"]).isEqualTo("https://app.example.com/logout-callback")
    }

    @Test
    fun `logout url rejects untrusted or invalid postLogoutRedirectUri even outside production`(): Unit = runBlocking {
        val invalidUris = listOf(
            "javascript:alert(1)",
            "http://evil.example.com/logout",
            "https://user:pass@app.example.com/logout",
            "https://app.example.com/logout#fragment"
        )
        for (invalid in invalidUris) {
            val mockEngine = MockEngine { request ->
                if (request.url.encodedPath == "/.well-known/openid-configuration") {
                    respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                } else {
                    respondError(HttpStatusCode.NotFound)
                }
            }
            val config = KbffConfiguration().apply {
                environment(isProduction = false)
                oidc {
                    authority = "https://auth.example.com"
                    clientId = "test-client"
                    redirectUri = "https://app.example.com/callback"
                    postLogoutRedirectUri = invalid
                }
            }
            val service = OidcService(HttpClient(mockEngine), config)
            val result = service.getLogoutUrl("id-token-123")
            assertTrue(result is Either.Left<*>, "Expected postLogoutRedirectUri '$invalid' to be rejected")
        }
    }

    @Test
    fun `validateCallbackIssuer enforces RFC 9207 iss when provider advertises support`(): Unit = runBlocking {
        val metadataWithIss = metadataResponse.replace(
            """"end_session_endpoint": "https://auth.example.com/connect/logout"""",
            """"end_session_endpoint": "https://auth.example.com/connect/logout", "authorization_response_iss_parameter_supported": true"""
        )
        val service = createService(MockEngine { request ->
            if (request.url.encodedPath == "/.well-known/openid-configuration") {
                respond(metadataWithIss, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
            } else {
                respondError(HttpStatusCode.NotFound)
            }
        })

        assertTrue(service.validateCallbackIssuer(null) is Either.Left)
        assertTrue(service.validateCallbackIssuer("https://evil.example.com") is Either.Left)
        assertTrue(service.validateCallbackIssuer("https://auth.example.com") is Either.Right)
    }

    @Test
    fun `token refresh rejects missing or non-positive expires_in and caps overflowing values`(): Unit = runBlocking {
        val invalidBodies = listOf(
            """{"access_token":"a1","token_type":"Bearer","refresh_token":"r1"}""",
            """{"access_token":"a1","token_type":"Bearer","refresh_token":"r1","expires_in":0}""",
            """{"access_token":"a1","token_type":"Bearer","refresh_token":"r1","expires_in":-10}"""
        )
        invalidBodies.forEach { body ->
            val service = createService(MockEngine { request ->
                when (request.url.encodedPath) {
                    "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                    "/connect/token" -> respond(body, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                    else -> respondError(HttpStatusCode.NotFound)
                }
            })
            val result = service.refreshTokensWithoutSessionValidation("old-refresh")
            assertTrue(result is Either.Left, "Expected rejection for $body")
        }

        val overflowBody = """{"access_token":"a1","token_type":"Bearer","refresh_token":"r1","expires_in":${Long.MAX_VALUE}}"""
        val overflowService = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> respond(overflowBody, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        val before = System.currentTimeMillis()
        val overflowResult = overflowService.refreshTokensWithoutSessionValidation("old-refresh")
        assertTrue(overflowResult is Either.Right)
        val expiresAt = overflowResult.value.expiresAt!!
        assertTrue(expiresAt > before)
        assertTrue(expiresAt <= System.currentTimeMillis() + KbffSession.ABSOLUTE_TIMEOUT_MILLIS + 1_000L)
    }

    @Test
    fun `malformed discovery metadata, non-primitive id_token, and UnresolvedAddressException return typed errors`(): Unit = runBlocking {
        val missingTokenEndpointMetadata = """
            {
              "issuer": "https://auth.example.com",
              "authorization_endpoint": "https://auth.example.com/connect/authorize",
              "jwks_uri": "https://auth.example.com/.well-known/jwks",
              "response_types_supported": ["code"],
              "subject_types_supported": ["public"],
              "id_token_signing_alg_values_supported": ["RS256"]
            }
        """.trimIndent()
        val missingMetaService = createService(MockEngine {
            respond(missingTokenEndpointMetadata, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
        })
        assertTrue(missingMetaService.getAuthorizationUrl("s", "n", "c") is Either.Left)

        val nonPrimitiveIdTokenService = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> respond(
                    """{"access_token":"a1","token_type":"Bearer","expires_in":300,"id_token":{}}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        val nonPrimitiveResult = nonPrimitiveIdTokenService.exchangeCodeForTokens(
            "code",
            "verifier",
            KbffSession(sessionId = "s1", nonce = "n1")
        )
        assertTrue(nonPrimitiveResult is Either.Left)

        val dnsFailureService = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> throw java.nio.channels.UnresolvedAddressException()
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        val dnsResult = dnsFailureService.refreshTokensWithoutSessionValidation("old-refresh")
        assertTrue(dnsResult is Either.Left && dnsResult.value is com.knowledgespike.feature.kbff.domain.model.NetworkError)
    }

    @Test
    fun `getUserInfoClaims strips authentication-context protocol claims and omits JsonNull scalars and null array items`(): Unit = runBlocking {
        val userInfoJson = """
            {
              "sub": "user-123",
              "acr": "mfa",
              "amr": ["hwk"],
              "auth_time": 1700000000,
              "azp": "spoofed-client",
              "iss": "https://spoofed.example.com",
              "aud": "spoofed-aud",
              "nonce": "spoofed-nonce",
              "at_hash": "spoofed-at-hash",
              "c_hash": "spoofed-c-hash",
              "sid": "spoofed-sid",
              "iat": 1700000001,
              "exp": 1700003600,
              "nbf": 1700000000,
              "jti": "spoofed-jti",
              "bff:logout_url": "/evil",
              "email": null,
              "roles": ["user", null]
            }
        """.trimIndent()
        val service = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/userinfo" -> respond(userInfoJson, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                else -> respondError(HttpStatusCode.NotFound)
            }
        })

        val result = service.getUserInfoClaims("access-token", expectedSubject = "user-123")
        assertTrue(result is Either.Right)
        assertEquals(
            listOf(KbffClaim("sub", "user-123"), KbffClaim("roles", "user")),
            result.value
        )
    }

    @Test
    fun `token response rejects non-Bearer or missing token_type and accepts case-insensitive bearer`(): Unit = runBlocking {
        listOf(
            """{"access_token":"a1","token_type":"DPoP","expires_in":3600}""",
            """{"access_token":"a1","token_type":"MAC","expires_in":3600}""",
            """{"access_token":"a1","token_type":" ","expires_in":3600}""",
            """{"access_token":"a1","expires_in":3600}"""
        ).forEach { invalidBody ->
            val service = createService(MockEngine { request ->
                when (request.url.encodedPath) {
                    "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                    "/connect/token" -> respond(invalidBody, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                    else -> respondError(HttpStatusCode.NotFound)
                }
            })
            val result = service.refreshTokensWithoutSessionValidation("rt-1")
            assertTrue(result is Either.Left, "Expected Left for body $invalidBody, got $result")
        }

        val lowercaseBearerService = createService(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(metadataResponse, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                "/connect/token" -> respond(
                    """{"access_token":"a1","token_type":"bearer","expires_in":3600}""",
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        assertTrue(lowercaseBearerService.refreshTokensWithoutSessionValidation("rt-1") is Either.Right)
    }
}
