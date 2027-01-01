package com.knowledgespike.feature.kbff.domain.model

import com.knowledgespike.feature.kbff.domain.util.loadCombinedTrustManager
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KbffConfigurationSecurityTest {
    @Test
    fun `session diagnostic redacts sensitive values and preserves serialization`() {
        val sensitive = listOf(
            "sentinel-session-id", "sentinel-access-token", "sentinel-id-token", "sentinel-refresh-token",
            "sentinel-code-verifier", "sentinel-state", "sentinel-nonce", "sentinel-return-url",
            "sentinel-csrf-token", "sentinel-claim-type", "sentinel-claim-value", "sentinel-claim-value-type",
            "sentinel-userinfo-type", "sentinel-userinfo-value", "sentinel-userinfo-value-type"
        )
        val session = KbffSession(
            sessionId = sensitive[0], accessToken = sensitive[1], idToken = sensitive[2], refreshToken = sensitive[3],
            expiresAt = 123L, createdAt = 456L, lastAccessedAt = 789L,
            codeVerifier = sensitive[4], state = sensitive[5], nonce = sensitive[6],
            returnUrl = sensitive[7], csrfToken = sensitive[8],
            claims = listOf(KbffClaim(sensitive[9], sensitive[10], sensitive[11])),
            userInfoClaims = listOf(KbffClaim(sensitive[12], sensitive[13], sensitive[14]))
        )
        val diagnostic = session.toString()
        sensitive.forEach { assertFalse(diagnostic.contains(it), "Diagnostic exposed $it") }
        assertEquals(
            "KbffSession(expiresAt=123, createdAt=456, lastAccessedAt=789, claimsCount=1, userInfoClaimsCount=1)",
            diagnostic
        )
        assertEquals(session, Json.decodeFromString<KbffSession>(Json.encodeToString(KbffSession.serializer(), session)))
        assertEquals(
            "KbffSession(expiresAt=null, createdAt=null, lastAccessedAt=null, claimsCount=0, userInfoClaimsCount=0)",
            KbffSession(sessionId = "sentinel-session-id").toString()
        )
    }

    @Test
    fun `proxy fetch metadata protection defaults on and can be disabled`() {
        val defaultSecurity = SecurityConfiguration()
        val explicitlyDisabled = KbffConfiguration().apply {
            security { enableProxyFetchMetadataProtection = false }
        }

        assertTrue(defaultSecurity.enableProxyFetchMetadataProtection)
        assertFalse(explicitlyDisabled.security.enableProxyFetchMetadataProtection)
    }

    private fun validProductionConfiguration(configure: OidcConfigurationBuilder.() -> Unit = {}) =
        KbffConfiguration().apply {
            oidc {
                authority = "https://identity.example.com"
                discoveryUrl = "https://identity.example.com/.well-known/openid-configuration"
                clientId = "test-client"
                clientSecret = "test-secret"
                redirectUri = "https://app.example.com/signin-oidc"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
                configure()
            }
        }

    @Test
    fun `proxy GET and HEAD defaults apply to direct DSL and serialized configuration`() {
        val defaultEndpoint = ProxyEndpoint("/api", "https://api.example.com")
        val explicitlyDisabledEndpoint = ProxyEndpoint("/private", "https://api.example.com", emptySet())
        val explicitlyConfiguredEndpoint = ProxyEndpoint("/custom", "https://api.example.com", setOf("OPTIONS"))
        val postOnlyEndpoint = ProxyEndpoint(
            "/write",
            "https://api.example.com",
            safeMethods = emptySet(),
            allowedMethods = setOf("POST")
        )
        val configuration = KbffConfiguration().apply {
            proxy {
                endpoint("/api", "https://api.example.com")
                endpoint("/private", "https://api.example.com", safeMethods = emptySet())
                endpoint("/custom", "https://api.example.com", safeMethods = setOf("OPTIONS"))
                endpoint("/write", "https://api.example.com", safeMethods = emptySet(), allowedMethods = setOf("POST"))
            }
        }
        val omittedSafeMethods = Json.decodeFromString<ProxyEndpoint>(
            """{"path":"/api","targetUrl":"https://api.example.com"}"""
        )
        val explicitlyEmptySafeMethods = Json.decodeFromString<ProxyEndpoint>(
            """{"path":"/api","targetUrl":"https://api.example.com","safeMethods":[]}"""
        )

        assertEquals(setOf("GET", "HEAD"), defaultEndpoint.safeMethods)
        assertEquals(emptySet(), explicitlyDisabledEndpoint.safeMethods)
        assertEquals(setOf("OPTIONS"), explicitlyConfiguredEndpoint.safeMethods)
        assertEquals(setOf("GET", "HEAD"), configuration.proxy.endpoints.first().safeMethods)
        assertEquals(emptySet(), configuration.proxy.endpoints[1].safeMethods)
        assertEquals(setOf("OPTIONS"), configuration.proxy.endpoints[2].safeMethods)
        assertEquals(setOf("GET", "HEAD"), omittedSafeMethods.safeMethods)
        assertEquals(emptySet(), explicitlyEmptySafeMethods.safeMethods)
        assertEquals(setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"), defaultEndpoint.allowedMethods)
        assertEquals(setOf("POST"), postOnlyEndpoint.allowedMethods)
        assertEquals(setOf("POST"), configuration.proxy.endpoints.last().allowedMethods)
        assertFailsWith<IllegalArgumentException> {
            ProxyEndpoint("/bad", "https://api.example.com", allowedMethods = setOf("TRACE"))
        }
    }

    @Test
    fun `production rejects insecure oidc endpoints`() {
        val configuration = validProductionConfiguration {
            discoveryUrl = "http://identity.example.com/.well-known/openid-configuration"
        }

        val failure = assertFailsWith<IllegalStateException> { configuration.validate() }
        assertTrue(failure.message.orEmpty().contains("OIDC discovery URL must use HTTPS"))
    }

    @Test
    fun `trusted ID token audiences must be unique nonblank values distinct from client ID`() {
        val valid = validProductionConfiguration {
            trustedIdTokenAudiences = listOf("resource-api")
        }
        valid.validate()
        assertEquals(listOf("resource-api"), valid.oidc.trustedIdTokenAudiences)

        listOf(
            listOf(""),
            listOf("resource-api", "resource-api"),
            listOf("test-client")
        ).forEach { audiences ->
            val invalid = validProductionConfiguration { trustedIdTokenAudiences = audiences }
            assertFailsWith<IllegalArgumentException> { invalid.validate() }
        }
    }

    @Test
    fun `production rejects insecure provider endpoint origins`() {
        val configuration = validProductionConfiguration {
            allowedEndpointOrigins = listOf("http://keys.example.com")
        }

        val failure = assertFailsWith<IllegalStateException> { configuration.validate() }
        assertTrue(failure.message.orEmpty().contains("OIDC allowed endpoint origin must use HTTPS"))
    }

    @Test
    fun `production rejects insecure proxy targets`() {
        val configuration = validProductionConfiguration().apply {
            proxy {
                endpoint("/api", "http://api.example.com")
            }
        }

        val failure = assertFailsWith<IllegalStateException> { configuration.validate() }
        assertTrue(failure.message.orEmpty().contains("Proxy endpoint /api must use HTTPS"))
    }

    @Test
    fun `nonproduction allows explicit loopback http endpoints`() {
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = "https://identity.example.com"
                allowedEndpointOrigins = listOf("http://127.0.0.1:8081")
            }
            proxy {
                endpoint("/api", "http://127.0.0.1:8082/api")
            }
        }

        configuration.validate()
    }

    @Test
    fun `missing or unreadable sslCertificatePath fails fast during validation`() {
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                sslCertificatePath = "/nonexistent/path/custom-ca.pem"
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `invalid sslCertificatePath fails fast during validation`(@TempDir tempDir: Path) {
        val invalidFile = tempDir.resolve("not-a-cert.pem")
        Files.writeString(invalidFile, "not a certificate")

        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                sslCertificatePath = invalidFile.toString()
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `valid sslCertificatePath passes validation and loads combined trust manager`(@TempDir tempDir: Path) {
        val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }
        val sampleCert = defaultTmf.trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()
            .acceptedIssuers
            .first()
        val pemFile = tempDir.resolve("custom-ca.pem")
        val pem = buildString {
            appendLine("-----BEGIN CERTIFICATE-----")
            appendLine(Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(sampleCert.encoded))
            appendLine("-----END CERTIFICATE-----")
        }
        Files.writeString(pemFile, pem)

        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                sslCertificatePath = pemFile.toString()
            }
        }

        configuration.validate()
        val combinedTrustManager = loadCombinedTrustManager(pemFile.toString())
        assertTrue(combinedTrustManager.acceptedIssuers.any { it == sampleCert })
    }

    @Test
    fun `production rejects blank authority, clientId, redirectUri, and required clientSecret`() {
        val base = { block: OidcConfigurationBuilder.() -> Unit ->
            KbffConfiguration().apply {
                oidc {
                    authority = "https://identity.example.com"
                    clientId = "test-client"
                    clientSecret = "test-secret"
                    redirectUri = "https://app.example.com/signin-oidc"
                    block()
                }
            }
        }

        assertFailsWith<IllegalStateException> { base { authority = "" }.validate() }
        assertFailsWith<IllegalStateException> { base { clientId = "" }.validate() }
        assertFailsWith<IllegalStateException> { base { redirectUri = "" }.validate() }
        assertFailsWith<IllegalStateException> {
            base {
                clientAuthenticationMethod = OidcClientAuthenticationMethod.CLIENT_SECRET_BASIC
                clientSecret = ""
            }.validate()
        }
        base {
            clientAuthenticationMethod = OidcClientAuthenticationMethod.NONE
            clientSecret = ""
        }.validate()
    }

    @Test
    fun `OIDC request timeout must be positive`() {
        val configuration = validProductionConfiguration { requestTimeoutMillis = 0 }

        val failure = assertFailsWith<IllegalArgumentException> { configuration.validate() }
        assertTrue(failure.message.orEmpty().contains("OIDC requestTimeoutMillis must be positive"))
    }

    @Test
    fun `proxy request body limit must fit in a byte array`() {
        assertFailsWith<IllegalArgumentException> {
            ProxyConfiguration(maxRequestBytes = 0)
        }
        assertFailsWith<IllegalArgumentException> {
            ProxyConfiguration(maxRequestBytes = Int.MAX_VALUE.toLong() + 1)
        }
    }

    @Test
    fun `invalid proxy endpoint paths are rejected during validation`() {
        val invalidPaths = listOf(
            "",
            "api",
            "//api",
            "/api//v1",
            "/api/../admin",
            "/api/..;/admin",
            "/api/%2fadmin",
            "/api?x=1",
            "/api#frag",
            "/api\\admin"
        )
        invalidPaths.forEach { badPath ->
            val config = KbffConfiguration().apply {
                environment(isProduction = false)
                proxy { endpoint(badPath, "https://api.example.com") }
            }
            assertFailsWith<IllegalArgumentException>("Expected failure for path '$badPath'") {
                config.validate()
            }
        }
    }

    @Test
    fun `configuration rejects missing openid scope, query in authority, and invalid csrfHeaderName`() {
        val noOpenId = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc { scopes = listOf("profile", "email") }
        }
        assertFailsWith<IllegalArgumentException> { noOpenId.validate() }

        val queryInAuthority = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc { authority = "https://idp.example.com?foo=bar" }
        }
        assertFailsWith<IllegalArgumentException> { queryInAuthority.validate() }

        val badCsrfHeader = KbffConfiguration().apply {
            environment(isProduction = false)
            security { csrfHeaderName = "Bad Header\r\n" }
        }
        assertFailsWith<IllegalArgumentException> { badCsrfHeader.validate() }
    }

    @Test
    fun `configuration rejects control chars in security headers invalid frameOptions root or reserved proxy paths and redacts clientSecret in JSON`() {
        listOf(
            SecurityConfiguration(csp = "default-src 'self'\r\nX-Injected: 1"),
            SecurityConfiguration(frameOptions = "ALLOW-FROM https://evil.example.com"),
            SecurityConfiguration(frameOptions = "DENY\n"),
            SecurityConfiguration(contentTypeOptions = "nosniff\r\n"),
            SecurityConfiguration(permissionsPolicy = "geolocation=()\u0000")
        ).forEach { badSecurity ->
            val cfg = KbffConfiguration().apply {
                environment(isProduction = false)
                security {
                    csp = badSecurity.csp
                    frameOptions = badSecurity.frameOptions
                    contentTypeOptions = badSecurity.contentTypeOptions
                    permissionsPolicy = badSecurity.permissionsPolicy
                }
            }
            assertFailsWith<IllegalArgumentException>("Expected failure for $badSecurity") {
                cfg.validate()
            }
        }

        listOf("/", "/bff", "/bff/user", "/signin-oidc", "/signin-oidc/sub", "/custom-cb", "/custom-cb/nested").forEach { reservedPath ->
            val cfg = KbffConfiguration().apply {
                environment(isProduction = false)
                oidc { redirectUri = "http://localhost:8080/custom-cb" }
                proxy { endpoint(reservedPath, "https://api.example.com") }
            }
            assertFailsWith<IllegalArgumentException>("Expected failure for reserved proxy path '$reservedPath'") {
                cfg.validate()
            }
        }

        val secretSentinel = "super-secret-oidc-credential-value"
        val configWithSecret = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = "https://auth.example.com"
                clientId = "my-client"
                clientSecret = secretSentinel
            }
        }
        val encodedConfig = Json.encodeToString(KbffConfiguration.serializer(), configWithSecret)
        val encodedOidc = Json.encodeToString(OidcConfiguration.serializer(), configWithSecret.oidc)
        assertFalse(encodedConfig.contains(secretSentinel), "KbffConfiguration JSON leaked clientSecret: $encodedConfig")
        assertFalse(encodedOidc.contains(secretSentinel), "OidcConfiguration JSON leaked clientSecret: $encodedOidc")

        // Deserializing explicit config JSON still populates clientSecret
        val decodedOidc = Json.decodeFromString<OidcConfiguration>("""{"clientId":"c","clientSecret":"$secretSentinel"}""")
        assertEquals(secretSentinel, decodedOidc.clientSecret)
    }
}