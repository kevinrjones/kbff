package com.knowledgespike.feature.kbff.domain.service

import arrow.core.Either
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.respondError
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Isolated
import java.io.IOException
import java.net.URI
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@Isolated("Changes JVM-wide HTTPS defaults in TLS regression tests")
class OidcServiceIdTokenValidationTest {
    private val issuer = "https://auth.example.com"
    private val expectedNonce = "expected-login-nonce"

    @Test
    fun `JWKS rejects hostname mismatch even with a permissive JVM default verifier`() = withPrivateCaServer { server, caPath, key ->
        val previous = HttpsURLConnection.getDefaultHostnameVerifier()
        HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
        try {
            val (service, client) = createService(
                "https://127.0.0.1:${server.address.port}/jwks",
                tokenResponse(signedIdToken(key)),
                certificatePath = caPath.toString()
            )
            try {
                val result = runBlocking { service.exchangeCodeForTokens("code", "verifier", loginSession()) }
                assertTrue(result is Either.Left, "A trusted certificate for another hostname must be rejected")
            } finally {
                service.close()
                client.close()
            }
        } finally {
            HttpsURLConnection.setDefaultHostnameVerifier(previous)
        }
    }

    @Test
    fun `JWKS trusts configured private CA but not an untrusted CA or permissive JVM socket factory`() =
        withPrivateCaServer { server, caPath, key ->
            val previous = HttpsURLConnection.getDefaultSSLSocketFactory()
            val trustAll = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val permissive = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trustAll), null) }
            HttpsURLConnection.setDefaultSSLSocketFactory(permissive.socketFactory)
            try {
                listOf(true, false).forEach { trustCa ->
                    val (service, client) = createService(
                        "https://localhost:${server.address.port}/jwks",
                        tokenResponse(signedIdToken(key)),
                        certificatePath = caPath.toString().takeIf { trustCa }
                    )
                    try {
                        val result = runBlocking { service.exchangeCodeForTokens("code", "verifier", loginSession()) }
                        assertEquals(trustCa, result is Either.Right, "JWKS private CA trust=$trustCa: $result")
                    } finally {
                        service.close()
                        client.close()
                    }
                }
            } finally {
                HttpsURLConnection.setDefaultSSLSocketFactory(previous)
            }
        }

    @Test
    fun `valid signed ID token and nonce establish session`() = withJwksServer { jwksUri, signingKey ->
        val (service, client) = createService(
            jwksUri,
            tokenResponse(signedIdToken(signingKey, nonce = expectedNonce))
        )
        try {
            val result = runBlocking {
                service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
            }

            assertTrue(result is Either.Right)
            val session = result.value
            assertEquals("access-token", session.accessToken)
            assertEquals("refresh-token", session.refreshToken)
            assertEquals("user-123", session.claims.single { it.type == "sub" }.value)
        } finally {
            client.close()
        }
    }

    @Test
    fun `invalid ID tokens are rejected during initial exchange`() = withJwksServer { jwksUri, signingKey ->
        val otherSigningKey = RSAKeyGenerator(2048).keyID("other-key").generate()
        val invalidTokens = listOf(
            "malformed" to "not.a.valid.jwt",
            "expired" to signedIdToken(
                signingKey,
                expiration = Date.from(Instant.now().minusSeconds(3600))
            ),
            "wrong issuer" to signedIdToken(signingKey, tokenIssuer = "https://other.example.com"),
            "wrong audience" to signedIdToken(signingKey, audience = "other-client"),
            "untrusted additional audience" to signedIdToken(
                signingKey,
                additionalAudiences = listOf("other-client")
            ),
            "mismatched authorized party" to signedIdToken(
                signingKey,
                additionalAudiences = listOf("other-client"),
                authorizedParty = "other-client"
            ),
            "future not-before" to signedIdToken(
                signingKey,
                notBefore = Date.from(Instant.now().plusSeconds(3600))
            ),
            "malformed not-before" to signedIdToken(signingKey, rawNotBefore = "later"),
            "wrong nonce" to signedIdToken(signingKey, nonce = "different-nonce"),
            "wrong signature" to signedIdToken(otherSigningKey, nonce = expectedNonce)
        )

        invalidTokens.forEach { (case, token) ->
            val trustedAudiences = if (case == "mismatched authorized party") listOf("other-client") else emptyList()
            val (service, client) = createService(
                jwksUri,
                tokenResponse(token),
                trustedIdTokenAudiences = trustedAudiences
            )
            try {
                val result = runBlocking {
                    service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
                }
                assertTrue(result is Either.Left<*>, "Expected $case ID token to be rejected, got $result")
                val expectedError = when (case) {
                    "untrusted additional audience" -> "ID token audience was not trusted for this client"
                    "mismatched authorized party" -> "ID token authorized party did not match this client"
                    "future not-before" -> "ID token is not yet valid"
                    else -> "Failed to validate ID token"
                }
                assertEquals(expectedError, (result as Either.Left).value.message)
            } finally {
                client.close()
            }
        }
    }

    @Test
    fun `explicitly trusted additional audience is accepted with this client as authorized party`() =
        withJwksServer { jwksUri, signingKey ->
            val token = signedIdToken(
                signingKey,
                additionalAudiences = listOf("trusted-resource"),
                authorizedParty = "test-client"
            )
            val (service, client) = createService(
                jwksUri,
                tokenResponse(token),
                trustedIdTokenAudiences = listOf("trusted-resource")
            )
            try {
                val result = runBlocking {
                    service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
                }

                assertTrue(result is Either.Right)
            } finally {
                service.close()
                client.close()
            }
        }

    @Test
    fun `not-before accepts absent past and values within the configured clock skew`() =
        withJwksServer { jwksUri, signingKey ->
            val tokens = listOf(
                signedIdToken(signingKey),
                signedIdToken(signingKey, notBefore = Date.from(Instant.now().minusSeconds(30))),
                signedIdToken(signingKey, notBefore = Date.from(Instant.now().plusSeconds(30)))
            )
            tokens.forEach { token ->
                val (service, client) = createService(jwksUri, tokenResponse(token))
                try {
                    val result = runBlocking {
                        service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
                    }
                    assertTrue(result is Either.Right, "Expected token within the not-before policy to be accepted")
                } finally {
                    service.close()
                    client.close()
                }
            }
        }

    @Test
    fun `refresh rejects mismatched authorized party and future not-before claims`() =
        withJwksServer { jwksUri, signingKey ->
            val invalidTokens = listOf(
                "mismatched authorized party" to signedIdToken(
                    signingKey,
                    nonce = null,
                    additionalAudiences = listOf("trusted-resource"),
                    authorizedParty = "other-client"
                ),
                "future not-before" to signedIdToken(
                    signingKey,
                    nonce = null,
                    notBefore = Date.from(Instant.now().plusSeconds(3600))
                )
            )
            invalidTokens.forEach { (case, token) ->
                val requests = AtomicInteger()
                val (service, client) = createService(
                    jwksUri,
                    tokenResponse(token),
                    tokenRequests = requests,
                    trustedIdTokenAudiences = listOf("trusted-resource")
                )
                try {
                    val result = runBlocking {
                        service.refreshTokens("previous-refresh-token", loginSession())
                    }

                    assertTrue(result is Either.Left<*>, "Expected refresh to reject $case")
                    assertEquals(1, requests.get(), "Expected refresh token request to be exercised for $case")
                } finally {
                    service.close()
                    client.close()
                }
            }
        }

    @Test
    fun `missing jwkSetURI in metadata is rejected cleanly`() = withJwksServer { jwksUri, signingKey ->
        val metadataWithoutJwks = """
            {
              "issuer": "$issuer",
              "authorization_endpoint": "$issuer/connect/authorize",
              "token_endpoint": "$issuer/connect/token",
              "response_types_supported": ["code"],
              "subject_types_supported": ["public"],
              "id_token_signing_alg_values_supported": ["RS256"]
            }
        """.trimIndent()
        val client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> respond(
                    metadataWithoutJwks,
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                "/connect/token" -> respond(
                    tokenResponse(signedIdToken(signingKey, nonce = expectedNonce)),
                    HttpStatusCode.OK,
                    headersOf(HttpHeaders.ContentType, "application/json")
                )
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = issuer
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/callback"
                allowedEndpointOrigins = listOf(jwksUri.toOrigin())
            }
        }
        val service = OidcService(client, configuration)
        try {
            val result = runBlocking {
                service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
            }
            assertTrue(result is Either.Left<*>)
            val message = (result as Either.Left).value.message
            assertTrue(
                message == "OIDC metadata did not declare a JWKS URI" ||
                    message == "Failed to parse OIDC metadata",
                "Unexpected error message: $message"
            )
        } finally {
            client.close()
        }
    }

    @Test
    fun `discovery issuer must match configured authority before token exchange`() =
        withJwksServer { jwksUri, signingKey ->
            val tokenRequests = AtomicInteger()
            val (service, client) = createService(
                jwksUri = jwksUri,
                tokenBody = tokenResponse(signedIdToken(signingKey)),
                tokenRequests = tokenRequests,
                metadataIssuer = "https://attacker.example.com"
            )
            try {
                val result = runBlocking {
                    service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
                }

                assertTrue(result is Either.Left<*>)
                assertEquals(0, tokenRequests.get())
            } finally {
                client.close()
            }
        }

    @Test
    fun `discovery endpoints outside the configured trust origin are rejected`() =
        withJwksServer { jwksUri, signingKey ->
            val (service, client) = createService(
                jwksUri = jwksUri,
                tokenBody = tokenResponse(signedIdToken(signingKey)),
                authorizationEndpoint = "https://attacker.example.com/authorize"
            )
            try {
                val result = runBlocking {
                    service.getAuthorizationUrl("state", expectedNonce, "challenge")
                }

                assertTrue(result is Either.Left<*>)
            } finally {
                client.close()
            }
        }

    @Test
    fun `discovery rejects insecure endpoint origins`() = withJwksServer { jwksUri, signingKey ->
        val (service, client) = createService(
            jwksUri = jwksUri,
            tokenBody = tokenResponse(signedIdToken(signingKey)),
            authorizationEndpoint = "http://auth.example.com/authorize"
        )
        try {
            val result = runBlocking {
                service.getAuthorizationUrl("state", expectedNonce, "challenge")
            }

            assertTrue(result is Either.Left<*>)
        } finally {
            client.close()
        }
    }

    @Test
    fun `discovery redirects are not followed`() = withJwksServer { jwksUri, signingKey ->
        val (service, client) = createService(
            jwksUri = jwksUri,
            tokenBody = tokenResponse(signedIdToken(signingKey)),
            discoveryRedirect = "https://attacker.example.com/.well-known/openid-configuration"
        )
        try {
            val result = runBlocking {
                service.getAuthorizationUrl("state", expectedNonce, "challenge")
            }

            assertTrue(result is Either.Left<*>)
        } finally {
            client.close()
        }
    }

    @Test
    fun `userinfo rejects missing and mismatched subjects`() = withJwksServer { jwksUri, signingKey ->
        val responses = listOf(
            "mismatched" to """{"sub":"different-user","name":"User"}""",
            "missing" to """{"name":"User"}"""
        )
        responses.forEach { (case, userInfoBody) ->
            val (service, client) = createService(
                jwksUri = jwksUri,
                tokenBody = tokenResponse(signedIdToken(signingKey)),
                userInfoBody = userInfoBody
            )
            try {
                val result = runBlocking {
                    service.getUserInfoClaims("access-token", expectedSubject = "user-123")
                }

                assertTrue(result is Either.Left<*>, "Expected $case UserInfo subject to be rejected")
            } finally {
                client.close()
            }
        }
    }

    @Test
    fun `JWKS redirects are rejected`() = withJwksServer { jwksUri, signingKey ->
        val redirectJwksUri = jwksUri.replace("/jwks", "/jwks-redirect")
        val (service, client) = createService(
            jwksUri = redirectJwksUri,
            tokenBody = tokenResponse(signedIdToken(signingKey))
        )
        try {
            val result = runBlocking {
                service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
            }

            assertTrue(result is Either.Left<*>)
        } finally {
            client.close()
        }
    }

    @Test
    fun `refresh rejects a replacement ID token with a different subject`() = withJwksServer { jwksUri, signingKey ->
        val replacement = signedIdToken(signingKey, nonce = null, subject = "different-user")
        val (service, client) = createService(jwksUri, tokenResponse(replacement))
        val previousSession = loginSession().copy(
            idToken = "previous-id-token",
            claims = listOf(
                KbffClaim("iss", issuer),
                KbffClaim("sub", "user-123"),
                KbffClaim("aud", "test-client")
            )
        )
        try {
            val result = runBlocking {
                service.refreshTokens("previous-refresh-token", previousSession)
            }

            assertTrue(result is Either.Left<*>)
        } finally {
            client.close()
        }
    }

    @Test
    fun `refresh rejects a replacement ID token with a different audience set`() =
        withJwksServer { jwksUri, signingKey ->
            val replacement = signedIdToken(signingKey, nonce = null, additionalAudiences = listOf("other-client"))
            val (service, client) = createService(jwksUri, tokenResponse(replacement))
            try {
                val result = runBlocking {
                    service.refreshTokens("previous-refresh-token", loginSession())
                }

                assertTrue(result is Either.Left<*>)
            } finally {
                client.close()
            }
        }

    @Test
    fun `missing or blank session nonce prevents token exchange`() = withJwksServer { jwksUri, signingKey ->
        val tokenRequests = AtomicInteger()
        val (service, client) = createService(
            jwksUri,
            tokenResponse(signedIdToken(signingKey, nonce = expectedNonce)),
            tokenRequests
        )
        try {
            listOf(null, "", "  ").forEach { nonce ->
                val result = runBlocking {
                    service.exchangeCodeForTokens("authorization-code", "verifier", loginSession(nonce))
                }
                assertTrue(result is Either.Left<*>, "Expected nonce '$nonce' to be rejected")
            }
            assertEquals(0, tokenRequests.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun `refresh without replacement ID token rejects stale identity claims`() = withJwksServer { jwksUri, _ ->
        val requests = AtomicInteger()
        val (service, client) = createService(
            jwksUri,
            tokenResponse(idToken = null, refreshToken = null),
            tokenRequests = requests,
            userInfoBody = """{"sub":"user-123","roles":["user"]}"""
        )
        val previousSession = loginSession().copy(
            accessToken = "old-access-token",
            idToken = "previous-id-token",
            refreshToken = "previous-refresh-token",
            claims = listOf(
                KbffClaim("iss", issuer),
                KbffClaim("sub", "user-123"),
                KbffClaim("aud", "test-client"),
                KbffClaim("roles", "admin")
            )
        )
        try {
            val result = runBlocking {
                service.refreshTokens("previous-refresh-token", previousSession)
            }

            assertTrue(result is Either.Left<*>, "A response without a replacement ID token must require reauthentication")
            assertEquals(
                "Token refresh response did not contain an ID token; reauthentication is required",
                (result as Either.Left).value.message
            )
            assertEquals(1, requests.get(), "The refresh regression must reach the token endpoint")
        } finally {
            client.close()
        }
    }

    @Test
    fun `refresh rejects mismatched token or missing session identity before token request`() =
        withJwksServer { jwksUri, signingKey ->
            val requests = AtomicInteger()
            val (service, client) = createService(jwksUri, tokenResponse(signedIdToken(signingKey, nonce = null)), requests)
            val session = loginSession().copy(refreshToken = "session-refresh-token")
            try {
                val cases = listOf(
                    "other-refresh-token" to session,
                    "session-refresh-token" to session.copy(refreshToken = null),
                    "session-refresh-token" to session.copy(claims = emptyList()),
                    "" to session.copy(refreshToken = "")
                )
                cases.forEach { (token, currentSession) ->
                    val result = runBlocking { service.refreshTokens(token, currentSession) }
                    assertTrue(result is Either.Left<*>)
                }
                assertEquals(0, requests.get())
            } finally {
                client.close()
            }
        }

    @Test
    fun `mismatched refresh token is rejected when provider would omit id token`() = withJwksServer { jwksUri, _ ->
        val requests = AtomicInteger()
        val (service, client) = createService(jwksUri, tokenResponse(idToken = null), requests)
        try {
            val result = runBlocking {
                service.refreshTokens("other-refresh-token", loginSession())
            }
            assertTrue(result is Either.Left<*>)
            assertEquals(0, requests.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun `refresh preserves original authentication time and rejects changed or unproven values`() =
        withJwksServer { jwksUri, signingKey ->
            val original = 1_700_000_000L
            data class Case(val originalTime: Long?, val replacementTime: Long?, val accepted: Boolean)
            val cases = listOf(
                Case(original, original, true),
                Case(original, original + 60, false),
                Case(original, null, true),
                Case(null, original, false),
                Case(null, null, true)
            )
            cases.forEach { case ->
                val replacement = signedIdToken(
                    signingKey, nonce = null,
                    authenticationTime = case.replacementTime?.let { Date(it * 1_000) }
                )
                val (service, client) = createService(jwksUri, tokenResponse(replacement))
                val session = loginSession().let { existing ->
                    existing.copy(claims = existing.claims + listOfNotNull(case.originalTime?.let { KbffClaim("auth_time", it.toString()) }))
                }
                try {
                    val result = runBlocking { service.refreshTokens("previous-refresh-token", session) }
                    if (case.accepted) {
                        assertTrue(result is Either.Right, "Expected acceptance for $case")
                        assertEquals(case.originalTime?.toString(), result.value.claims.singleOrNull { it.type == "auth_time" }?.value)
                    } else {
                        assertTrue(result is Either.Left<*>, "Expected rejection for $case")
                    }
                } finally {
                    client.close()
                }
            }
        }

    @Test
    fun `refresh validates replacement ID token and accepts refresh nonce rules`() = withJwksServer { jwksUri, signingKey ->
        val replacement = signedIdToken(signingKey, nonce = null)
        val (service, client) = createService(
            jwksUri,
            tokenResponse(replacement),
            userInfoBody = """{"sub":"user-123","roles":["user"]}"""
        )
        val previousSession = loginSession().copy(
            userInfoClaims = listOf(
                KbffClaim("sub", "user-123"),
                KbffClaim("roles", "admin")
            )
        )
        try {
            val result = runBlocking {
                service.refreshTokens("previous-refresh-token", previousSession)
            }

            assertTrue(result is Either.Right)
            assertEquals(replacement, result.value.idToken)
            assertEquals(
                listOf(KbffClaim("sub", "user-123"), KbffClaim("roles", "user")),
                result.value.userInfoClaims
            )
        } finally {
            client.close()
        }
    }

    @Test
    fun `refresh rejects unavailable UserInfo instead of retaining old authorization claims`() =
        withJwksServer { jwksUri, signingKey ->
            val replacement = signedIdToken(signingKey, nonce = null)
            val (service, client) = createService(jwksUri, tokenResponse(replacement))
            val previousSession = loginSession().copy(
                userInfoClaims = listOf(
                    KbffClaim("sub", "user-123"),
                    KbffClaim("roles", "admin")
                )
            )
            try {
                val result = runBlocking {
                    service.refreshTokens("previous-refresh-token", previousSession)
                }

                assertTrue(result is Either.Left<*>)
            } finally {
                client.close()
            }
        }

    @Test
    fun `refresh rejects invalid replacement ID token`() = withJwksServer { jwksUri, signingKey ->
        val replacement = signedIdToken(signingKey, nonce = "unexpected-refresh-nonce")
        val (service, client) = createService(jwksUri, tokenResponse(replacement))
        try {
            val result = runBlocking {
                service.refreshTokens("previous-refresh-token", loginSession())
            }

            assertTrue(result is Either.Left<*>)
        } finally {
            client.close()
        }
    }

    @Test
    fun `JWKS total deadline stops a slow trickle response`() = withSlowJwksServer { jwksUri, signingKey ->
        val replacement = signedIdToken(signingKey, nonce = null)
        val (service, client) = createService(
            jwksUri,
            tokenResponse(replacement),
            requestTimeoutMillis = 150
        )
        val startedAt = System.nanoTime()
        try {
            val result = runBlocking {
                service.refreshTokens("previous-refresh-token", loginSession())
            }
            val elapsedMillis = (System.nanoTime() - startedAt) / 1_000_000

            assertTrue(result is Either.Left<*>)
            assertTrue(
                elapsedMillis < 800,
                "Expected the JWKS total deadline to stop the slow response, elapsed=$elapsedMillis ms"
            )
        } finally {
            client.close()
        }
    }

    @Test
    fun `valid tokens reuse cached JWKS`() {
        val requests = AtomicInteger()
        withJwksServer(requests) { jwksUri, signingKey ->
            val (service, client) = createService(jwksUri, tokenResponse(signedIdToken(signingKey)))
            try {
                repeat(2) {
                    val result = runBlocking {
                        service.exchangeCodeForTokens("authorization-code", "verifier", loginSession())
                    }
                    assertTrue(result is Either.Right)
                }
                assertEquals(1, requests.get())
            } finally {
                service.close()
                client.close()
            }
        }
    }

    @Test
    fun `same key ID rotation refreshes the cached signing key`() {
        val original = RSAKeyGenerator(2048).keyID("shared").generate()
        val rotated = RSAKeyGenerator(2048).keyID("shared").generate()
        val rotatedAgain = RSAKeyGenerator(2048).keyID("shared").generate()
        val keys = AtomicReference(JWKSet(original.toPublicJWK()).toString())
        val token = AtomicReference(tokenResponse(signedIdToken(original)))
        val requests = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                requests.incrementAndGet()
                val body = keys.get().toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }
        val (service, client) = createService(
            "http://127.0.0.1:${server.address.port}/jwks", token.get(), tokenBodyProvider = token::get
        )
        try {
            runBlocking {
                suspend fun exchange() = service.exchangeCodeForTokens("code", "verifier", loginSession())
                assertTrue(exchange() is Either.Right)
                assertEquals(1, requests.get())
                keys.set(JWKSet(rotated.toPublicJWK()).toString())
                token.set(tokenResponse(signedIdToken(rotated)))
                delay(1_100)
                assertTrue(exchange() is Either.Right, "The new key with the same ID should validate")
                assertEquals(2, requests.get())
                token.set(tokenResponse(signedIdToken(original)))
                assertTrue(exchange() is Either.Left, "The replaced key must not validate")
                keys.set(JWKSet(rotatedAgain.toPublicJWK()).toString())
                token.set(tokenResponse(signedIdToken(rotatedAgain, nonce = "wrong-nonce")))
                delay(1_100)
                assertTrue(exchange() is Either.Left, "A refreshed signature must not bypass nonce validation")
                assertEquals(3, requests.get())
                token.set(tokenResponse(signedIdToken(rotatedAgain)))
                assertTrue(exchange() is Either.Right)
                assertEquals(3, requests.get())
            }
        } finally {
            service.close()
            client.close()
            server.stop(0)
        }
    }

    @Test
    fun `concurrent invalid signatures are rejected with rate limited refreshes`() {
        val requests = AtomicInteger()
        withJwksServer(requests) { jwksUri, signingKey ->
            val impostor = RSAKeyGenerator(2048).keyID(signingKey.keyID).generate()
            val token = AtomicReference(tokenResponse(signedIdToken(signingKey)))
            val (service, client) = createService(jwksUri, token.get(), tokenBodyProvider = token::get)
            try {
                runBlocking {
                    suspend fun exchange() = service.exchangeCodeForTokens("code", "verifier", loginSession())
                    assertTrue(exchange() is Either.Right)
                    token.set(tokenResponse(signedIdToken(impostor)))
                    delay(1_100)
                    val results = (1..20).map { async(Dispatchers.Default) { exchange() } }.awaitAll()
                    assertTrue(results.all { it is Either.Left })
                    assertEquals(2, requests.get(), "Concurrent failures should trigger only one refresh")
                    assertTrue(exchange() is Either.Left)
                    assertEquals(2, requests.get(), "Repeated failures must respect the refresh interval")
                    token.set(tokenResponse(signedIdToken(signingKey)))
                    assertTrue(exchange() is Either.Right)
                    delay(1_100)
                    token.set(tokenResponse(signedIdToken(impostor)))
                    assertTrue(exchange() is Either.Left)
                    assertEquals(3, requests.get(), "A later failure may trigger one more refresh")
                }
            } finally {
                service.close()
                client.close()
            }
        }
    }

    @Test
    fun `cancelling slow JWKS validation releases the calling dispatcher`() {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val key = RSAKeyGenerator(2048).keyID("test-key").generate()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                started.countDown()
                try {
                    release.await(5, TimeUnit.SECONDS)
                    val body = JWKSet(key.toPublicJWK()).toString().toByteArray()
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } catch (_: IOException) {
                    exchange.close()
                }
            }
            start()
        }
        val (service, client) = createService(
            "http://127.0.0.1:${server.address.port}/jwks", tokenResponse(signedIdToken(key))
        )
        val dispatcher = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        try {
            runBlocking {
                val request = async(dispatcher) {
                    service.exchangeCodeForTokens("code", "verifier", loginSession())
                }
                assertTrue(withContext(Dispatchers.IO) { started.await(3, TimeUnit.SECONDS) })
                withTimeout(700) { request.cancelAndJoin() }
                withTimeout(700) { withContext(dispatcher) { assertTrue(request.isCancelled) } }
            }
        } finally {
            release.countDown()
            dispatcher.close()
            service.close()
            client.close()
            server.stop(0)
        }
    }

    @Test
    fun `rotated keys refresh and invalid signatures remain rejected`() {
        val original = RSAKeyGenerator(2048).keyID("original").generate()
        val rotated = RSAKeyGenerator(2048).keyID("rotated").generate()
        val impostor = RSAKeyGenerator(2048).keyID("original").generate()
        val keys = AtomicReference(JWKSet(original.toPublicJWK()).toString())
        val token = AtomicReference(tokenResponse(signedIdToken(original)))
        val requests = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                requests.incrementAndGet()
                val body = keys.get().toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }
        val (service, client) = createService(
            "http://127.0.0.1:${server.address.port}/jwks", token.get(), tokenBodyProvider = token::get
        )
        try {
            runBlocking {
                suspend fun exchange() = service.exchangeCodeForTokens("code", "verifier", loginSession())
                assertTrue(exchange() is Either.Right)
                listOf(
                    signedIdToken(original, tokenIssuer = "https://wrong.example.com"),
                    signedIdToken(original, audience = "wrong-client"),
                    signedIdToken(original, nonce = "wrong-nonce"),
                    signedIdToken(original, expiration = Date.from(Instant.now().minusSeconds(3_600)))
                ).forEach { invalid ->
                    token.set(tokenResponse(invalid))
                    assertTrue(exchange() is Either.Left)
                }
                token.set(tokenResponse(signedIdToken(impostor)))
                assertTrue(exchange() is Either.Left)
                assertEquals(1, requests.get())
                keys.set(JWKSet(rotated.toPublicJWK()).toString())
                token.set(tokenResponse(signedIdToken(rotated)))
                delay(1_100)
                assertTrue(exchange() is Either.Right)
                assertEquals(2, requests.get())
                delay(1_100)
                token.set(tokenResponse(signedIdToken(original)))
                assertTrue(exchange() is Either.Left)
            }
        } finally {
            service.close()
            client.close()
            server.stop(0)
        }
    }

    @Test
    fun `oversized JWKS response is rejected`() {
        val key = RSAKeyGenerator(2048).keyID("test-key").generate()
        val body = (JWKSet(key.toPublicJWK()).toString() + " ".repeat(OidcService.MAX_JWKS_BYTES)).toByteArray()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                try {
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } catch (_: IOException) {
                    exchange.close()
                }
            }
            start()
        }
        val (service, client) = createService(
            "http://127.0.0.1:${server.address.port}/jwks", tokenResponse(signedIdToken(key))
        )
        try {
            val result = runBlocking { service.exchangeCodeForTokens("code", "verifier", loginSession()) }
            assertTrue(result is Either.Left)
        } finally {
            service.close()
            client.close()
            server.stop(0)
        }
    }

    @Test
    fun `concurrent validations share one JWKS fetch`() {
        val requests = AtomicInteger()
        withJwksServer(requests) { jwksUri, key ->
            val (service, client) = createService(jwksUri, tokenResponse(signedIdToken(key)))
            try {
                runBlocking {
                    val results = (1..20).map {
                        async(Dispatchers.Default) {
                            service.exchangeCodeForTokens("code", "verifier", loginSession())
                        }
                    }.awaitAll()
                    assertTrue(results.all { it is Either.Right })
                    assertEquals(1, requests.get())
                }
            } finally {
                service.close()
                client.close()
            }
        }
    }

    @Test
    fun `slow concurrent JWKS requests saturate bounded capacity and recover after cancellation`() {
        val started = CountDownLatch(4)
        val release = CountDownLatch(1)
        val key = RSAKeyGenerator(2048).keyID("test-key").generate()
        val serverExecutor = Executors.newFixedThreadPool(4)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            executor = serverExecutor
            createContext("/jwks") { exchange ->
                started.countDown()
                try {
                    release.await(8, TimeUnit.SECONDS)
                    val body = JWKSet(key.toPublicJWK()).toString().toByteArray()
                    exchange.responseHeaders.add("Content-Type", "application/json")
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } catch (_: IOException) {
                    exchange.close()
                }
            }
            start()
        }
        val uri = "http://127.0.0.1:${server.address.port}/jwks"
        val services = (1..4).map { createService(uri, tokenResponse(signedIdToken(key)), jwksQueueCapacity = 32) }
        val shortDeadline = createService(uri, tokenResponse(signedIdToken(key)), requestTimeoutMillis = 250)
        try {
            runBlocking {
                val active = services.map { (service, _) ->
                    async(Dispatchers.Default) { service.exchangeCodeForTokens("code", "verifier", loginSession()) }
                }
                assertTrue(withContext(Dispatchers.IO) { started.await(3, TimeUnit.SECONDS) })
                // Saturate a single service's instance-scoped queue (4 threads + 32 queue = 36, so 44 overflows by >= 8)
                val queued = (1..44).map {
                    async(Dispatchers.Default) {
                        services.first().first.exchangeCodeForTokens("code", "verifier", loginSession())
                    }
                }
                withTimeout(3_000) {
                    while (queued.count { it.isCompleted } < 8) delay(10)
                }
                assertTrue(queued.filter { it.isCompleted }.all { it.await() is Either.Left })
                queued.forEach { it.cancelAndJoin() }
                val timedOut = withTimeout(1_000) {
                    shortDeadline.first.exchangeCodeForTokens("code", "verifier", loginSession())
                }
                assertTrue(timedOut is Either.Left)
                release.countDown()
                assertTrue(withTimeout(3_000) { active.awaitAll() }.all { it is Either.Right })
                assertTrue(services.first().first.exchangeCodeForTokens("code", "verifier", loginSession()) is Either.Right)
            }
        } finally {
            release.countDown()
            services.forEach { (service, client) -> service.close(); client.close() }
            shortDeadline.first.close()
            shortDeadline.second.close()
            server.stop(0)
            serverExecutor.shutdownNow()
        }
    }

    @Test
    fun `ID token validation verifies at_hash when present and rejects mismatches`() {
        val key = com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).keyID("at-hash-key").generate()
        val jwks = JWKSet(key.toPublicJWK()).toString()
        val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                val body = jwks.toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }
        val jwksUri = "http://127.0.0.1:${server.address.port}/jwks"
        val accessToken = "access-token"
        val validAtHash = com.nimbusds.openid.connect.sdk.claims.AccessTokenHash.compute(
            com.nimbusds.oauth2.sdk.token.BearerAccessToken(accessToken),
            com.nimbusds.jose.JWSAlgorithm.RS256,
            null
        ).value

        fun tokenWithAtHash(atHash: String?): String {
            val now = java.time.Instant.now()
            val claimsBuilder = com.nimbusds.jwt.JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject("user-123")
                .audience("test-client")
                .issueTime(java.util.Date.from(now))
                .expirationTime(java.util.Date.from(now.plusSeconds(300)))
                .claim("nonce", expectedNonce)
            if (atHash != null) claimsBuilder.claim("at_hash", atHash)
            val jwt = com.nimbusds.jwt.SignedJWT(
                com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256).keyID(key.keyID).build(),
                claimsBuilder.build()
            )
            jwt.sign(com.nimbusds.jose.crypto.RSASSASigner(key.toPrivateKey()))
            return tokenResponse(jwt.serialize())
        }

        val (validService, validClient) = createService(jwksUri, tokenWithAtHash(validAtHash))
        val (mismatchService, mismatchClient) = createService(jwksUri, tokenWithAtHash("wrong-at-hash-value"))
        val (absentService, absentClient) = createService(jwksUri, tokenWithAtHash(null))
        try {
            runBlocking {
                assertTrue(validService.exchangeCodeForTokens("code", "verifier", loginSession()) is Either.Right)
                assertTrue(mismatchService.exchangeCodeForTokens("code", "verifier", loginSession()) is Either.Left)
                assertTrue(absentService.exchangeCodeForTokens("code", "verifier", loginSession()) is Either.Right)
            }
        } finally {
            validService.close(); validClient.close()
            mismatchService.close(); mismatchClient.close()
            absentService.close(); absentClient.close()
            server.stop(0)
        }
    }

    @Test
    fun `40 simultaneous validations coalesce single-flight JWKS refresh during key rotation`() {
        val key1 = RSAKeyGenerator(2048).keyID("key-1").generate()
        val key2 = RSAKeyGenerator(2048).keyID("key-2").generate()
        val activeJwks = java.util.concurrent.atomic.AtomicReference(JWKSet(key1.toPublicJWK()).toString())
        val jwksFetches = AtomicInteger(0)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                jwksFetches.incrementAndGet()
                Thread.sleep(150)
                val body = activeJwks.get().toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }
        val jwksUri = "http://127.0.0.1:${server.address.port}/jwks"
        val currentToken = java.util.concurrent.atomic.AtomicReference(tokenResponse(signedIdToken(key1)))
        val (service, client) = createService(jwksUri, "", tokenBodyProvider = { currentToken.get() })
        try {
            runBlocking {
                // Prime cache with key1
                assertTrue(service.exchangeCodeForTokens("code", "verifier", loginSession()) is Either.Right)
                assertEquals(1, jwksFetches.get())

                // Wait past 1s refresh interval and rotate to key2
                delay(1_050)
                activeJwks.set(JWKSet(key2.toPublicJWK()).toString())
                currentToken.set(tokenResponse(signedIdToken(key2)))

                val results = (1..40).map {
                    async(Dispatchers.Default) {
                        service.exchangeCodeForTokens("code", "verifier", loginSession())
                    }
                }.awaitAll()

                assertTrue(results.all { it is Either.Right }, "Expected all 40 rotated validations to succeed")
                assertEquals(2, jwksFetches.get(), "Expected single-flight refresh to fetch JWKS exactly once on rotation")
            }
        } finally {
            service.close()
            client.close()
            server.stop(0)
        }
    }

    @Test
    fun `ID token validation omits null custom claims and null array elements instead of coercing to empty strings`(): Unit =
        withJwksServer { jwksUri, signingKey ->
            val nowEpoch = Instant.now().epochSecond
            val rawPayload = """
                {
                  "iss": "$issuer",
                  "sub": "user-123",
                  "aud": "test-client",
                  "iat": ${nowEpoch - 10},
                  "exp": ${nowEpoch + 3600},
                  "nonce": "$expectedNonce",
                  "custom_null": null,
                  "groups": ["engineering", null]
                }
            """.trimIndent()
            val jwt = SignedJWT(
                JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.keyID).build(),
                JWTClaimsSet.parse(rawPayload)
            ).apply { sign(RSASSASigner(signingKey)) }.serialize()

            val (service, client) = createService(jwksUri, tokenResponse(jwt))
            try {
                val result = runBlocking {
                    service.exchangeCodeForTokens("code", "verifier", loginSession())
                }
                assertTrue(result is Either.Right)
                val claims = result.value.claims
                assertTrue(claims.none { it.type == "custom_null" })
                assertEquals(listOf(KbffClaim("groups", "engineering")), claims.filter { it.type == "groups" })
                assertTrue(claims.none { it.value.isEmpty() && (it.type == "custom_null" || it.type == "groups") })
            } finally {
                service.close()
                client.close()
            }
        }

    @Test
    fun `ID token validation rejects blank or whitespace-only sub claim`(): Unit =
        withJwksServer { jwksUri, signingKey ->
            val blankSubToken = signedIdToken(signingKey, subject = "   ")
            val (service, client) = createService(jwksUri, tokenResponse(blankSubToken))
            try {
                val result = runBlocking {
                    service.exchangeCodeForTokens("code", "verifier", loginSession())
                }
                assertTrue(result is Either.Left, "Expected blank sub ID token to be rejected")
            } finally {
                service.close()
                client.close()
            }
        }

    @Test
    fun `10 rapid validation calls against a JWKS server returning 500 make at most 1 outbound JWKS request within refresh interval`() {
        val jwksRequests = AtomicInteger(0)
        val key = RSAKeyGenerator(2048).keyID("failing-jwks-key").generate()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                jwksRequests.incrementAndGet()
                val errBody = "upstream error".toByteArray()
                exchange.sendResponseHeaders(500, errBody.size.toLong())
                exchange.responseBody.use { it.write(errBody) }
            }
            start()
        }
        val (service, client) = createService(
            "http://127.0.0.1:${server.address.port}/jwks",
            tokenResponse(signedIdToken(key))
        )
        try {
            runBlocking {
                val results = (1..10).map {
                    async(Dispatchers.Default) {
                        service.exchangeCodeForTokens("code", "verifier", loginSession())
                    }
                }.awaitAll()
                assertTrue(results.all { it is Either.Left })
                assertEquals(1, jwksRequests.get(), "Expected at most 1 outbound JWKS HTTP request on upstream 500")
            }
        } finally {
            service.close()
            client.close()
            server.stop(0)
        }
    }

    private fun createService(
        jwksUri: String,
        tokenBody: String,
        tokenRequests: AtomicInteger = AtomicInteger(),
        metadataIssuer: String = issuer,
        authorizationEndpoint: String = "$issuer/connect/authorize",
        userInfoBody: String? = null,
        discoveryRedirect: String? = null,
        requestTimeoutMillis: Long = 10_000,
        tokenBodyProvider: () -> String = { tokenBody },
        certificatePath: String? = null,
        jwksQueueCapacity: Int = 64,
        trustedIdTokenAudiences: List<String> = emptyList()
    ): Pair<OidcService, HttpClient> {
        val metadata = """
            {
              "issuer": "$metadataIssuer",
              "authorization_endpoint": "$authorizationEndpoint",
              "token_endpoint": "$issuer/connect/token",
              "userinfo_endpoint": "$issuer/connect/userinfo",
              "jwks_uri": "$jwksUri",
              "end_session_endpoint": "$issuer/connect/logout",
              "response_types_supported": ["code"],
              "subject_types_supported": ["public"],
              "id_token_signing_alg_values_supported": ["RS256"]
            }
        """.trimIndent()
        val client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/.well-known/openid-configuration" -> if (discoveryRedirect == null) {
                    respond(metadata, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                } else {
                    respond(
                        "",
                        HttpStatusCode.Found,
                        headersOf(HttpHeaders.Location, discoveryRedirect)
                    )
                }
                "/connect/token" -> {
                    tokenRequests.incrementAndGet()
                    respond(tokenBodyProvider(), HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                }
                "/connect/userinfo" -> userInfoBody?.let {
                    respond(it, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
                } ?: respondError(HttpStatusCode.NotFound)
                else -> respondError(HttpStatusCode.NotFound)
            }
        })
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = issuer
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/callback"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
                allowedEndpointOrigins = listOf(jwksUri.toOrigin())
                this.trustedIdTokenAudiences = trustedIdTokenAudiences
                this.requestTimeoutMillis = requestTimeoutMillis
                sslCertificatePath = certificatePath
            }
        }
        assertEquals(requestTimeoutMillis, configuration.oidc.requestTimeoutMillis)
        return OidcService(client, configuration, jwksQueueCapacity = jwksQueueCapacity) to client
    }

    private fun loginSession(nonce: String? = expectedNonce) = KbffSession(
        sessionId = "test-session",
        refreshToken = "previous-refresh-token",
        state = "test-state",
        nonce = nonce,
        codeVerifier = "test-verifier",
        claims = listOf(
            KbffClaim("iss", issuer),
            KbffClaim("sub", "user-123"),
            KbffClaim("aud", "test-client")
        )
    )

    private fun String.toOrigin(): String {
        val uri = URI.create(this)
        return "${uri.scheme}://${uri.host}:${uri.port}"
    }

    private fun tokenResponse(idToken: String?, refreshToken: String? = "refresh-token"): String =
        buildJsonObject {
            put("access_token", "access-token")
            put("token_type", "Bearer")
            put("expires_in", 3600)
            idToken?.let { put("id_token", it) }
            refreshToken?.let { put("refresh_token", it) }
        }.toString()

    private fun signedIdToken(
        signingKey: RSAKey,
        tokenIssuer: String = issuer,
        audience: String = "test-client",
        nonce: String? = expectedNonce,
        subject: String = "user-123",
        additionalAudiences: List<String> = emptyList(),
        expiration: Date = Date.from(Instant.now().plusSeconds(3600)),
        authenticationTime: Date? = null,
        authorizedParty: String? = audience.takeIf { additionalAudiences.isNotEmpty() },
        notBefore: Date? = null,
        rawNotBefore: String? = null
    ): String {
        val claims = JWTClaimsSet.Builder()
            .issuer(tokenIssuer)
            .subject(subject)
            .audience(listOf(audience) + additionalAudiences)
            .issueTime(Date.from(Instant.now().minusSeconds(10)))
            .expirationTime(expiration)
            .apply {
                nonce?.let { claim("nonce", it) }
                authenticationTime?.let { claim("auth_time", it.time / 1_000) }
                authorizedParty?.let { claim("azp", it) }
                if (rawNotBefore != null) claim("nbf", rawNotBefore) else notBefore?.let { notBeforeTime(it) }
            }
            .build()
        val jwt = SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.keyID).build(),
            claims
        )
        jwt.sign(RSASSASigner(signingKey))
        return jwt.serialize()
    }

    private fun <T> withJwksServer(requests: AtomicInteger = AtomicInteger(), block: (String, RSAKey) -> T): T {
        val signingKey = RSAKeyGenerator(2048).keyID("test-key").generate()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks-redirect") { exchange ->
                exchange.responseHeaders.add("Location", "/jwks")
                exchange.sendResponseHeaders(302, -1)
                exchange.close()
            }
            createContext("/jwks") { exchange ->
                requests.incrementAndGet()
                val body = JWKSet(listOf(signingKey.toPublicJWK())).toString().toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }
        return try {
            block("http://127.0.0.1:${server.address.port}/jwks", signingKey)
        } finally {
            server.stop(0)
        }
    }

    private fun <T> withSlowJwksServer(block: (String, RSAKey) -> T): T {
        val signingKey = RSAKeyGenerator(2048).keyID("test-key").generate()
        val body = "{\"keys\":[]}".toByteArray()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/jwks") { exchange ->
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, 0)
                try {
                    exchange.responseBody.use { output ->
                        body.forEach { byte ->
                            output.write(byte.toInt())
                            output.flush()
                            Thread.sleep(100)
                        }
                    }
                } catch (_: IOException) {
                    // The client must close the response when the total deadline expires.
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            start()
        }
        return try {
            block("http://127.0.0.1:${server.address.port}/jwks", signingKey)
        } finally {
            server.stop(0)
        }
    }
}

internal fun <T> withPrivateCaServer(block: (HttpsServer, Path, RSAKey) -> T): T {
    val directory = Files.createTempDirectory(Files.createDirectories(Path.of("build")), "oidc-tls-")
    val caStore = directory.resolve("ca.p12")
    val serverStore = directory.resolve("server.p12")
    val caCertificate = directory.resolve("ca.pem")
    val request = directory.resolve("server.csr")
    val signedCertificate = directory.resolve("server.pem")
    val password = "test-password"
    val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
    fun keytool(vararg args: String) {
        val process = ProcessBuilder(keytool, *args).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        check(process.waitFor(30, TimeUnit.SECONDS) && process.exitValue() == 0) { "keytool failed: $output" }
    }
    try {
        keytool("-genkeypair", "-alias", "ca", "-dname", "CN=Test CA", "-keyalg", "RSA", "-keysize", "2048", "-ext", "bc=ca:true", "-validity", "2", "-keystore", caStore.toString(), "-storepass", password)
        keytool("-exportcert", "-rfc", "-alias", "ca", "-keystore", caStore.toString(), "-storepass", password, "-file", caCertificate.toString())
        keytool("-genkeypair", "-alias", "server", "-dname", "CN=localhost", "-keyalg", "RSA", "-keysize", "2048", "-keystore", serverStore.toString(), "-storepass", password)
        keytool("-certreq", "-alias", "server", "-keystore", serverStore.toString(), "-storepass", password, "-file", request.toString())
        keytool("-gencert", "-rfc", "-alias", "ca", "-keystore", caStore.toString(), "-storepass", password, "-infile", request.toString(), "-outfile", signedCertificate.toString(), "-validity", "2", "-ext", "SAN=dns:localhost", "-ext", "EKU=serverAuth")
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", caCertificate.toString(), "-keystore", serverStore.toString(), "-storepass", password)
        keytool("-importcert", "-noprompt", "-alias", "server", "-file", signedCertificate.toString(), "-keystore", serverStore.toString(), "-storepass", password)
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            Files.newInputStream(serverStore).use { load(it, password.toCharArray()) }
        }
        val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore, password.toCharArray())
        }
        val sslContext = SSLContext.getInstance("TLS").apply { init(keyManagers.keyManagers, null, null) }
        val key = RSAKeyGenerator(2048).keyID("tls-test-key").generate()
        val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            httpsConfigurator = HttpsConfigurator(sslContext)
            createContext("/jwks") { exchange ->
                val body = JWKSet(key.toPublicJWK()).toString().toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }
        return try { block(server, caCertificate, key) } finally { server.stop(0) }
    } finally {
        Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}