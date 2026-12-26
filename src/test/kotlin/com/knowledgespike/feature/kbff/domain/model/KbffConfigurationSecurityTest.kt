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
import kotlin.test.assertTrue

class KbffConfigurationSecurityTest {
    @Test
    fun `proxy GET and HEAD defaults apply to direct DSL and serialized configuration`() {
        val defaultEndpoint = ProxyEndpoint("/api", "https://api.example.com")
        val explicitlyDisabledEndpoint = ProxyEndpoint("/private", "https://api.example.com", emptySet())
        val explicitlyConfiguredEndpoint = ProxyEndpoint("/custom", "https://api.example.com", setOf("OPTIONS"))
        val configuration = KbffConfiguration().apply {
            proxy {
                endpoint("/api", "https://api.example.com")
                endpoint("/private", "https://api.example.com", safeMethods = emptySet())
                endpoint("/custom", "https://api.example.com", safeMethods = setOf("OPTIONS"))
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
        assertEquals(setOf("OPTIONS"), configuration.proxy.endpoints.last().safeMethods)
        assertEquals(setOf("GET", "HEAD"), omittedSafeMethods.safeMethods)
        assertEquals(emptySet(), explicitlyEmptySafeMethods.safeMethods)
    }

    @Test
    fun `production rejects insecure oidc endpoints`() {
        val configuration = KbffConfiguration().apply {
            oidc {
                authority = "http://identity.example.com"
                redirectUri = "http://app.example.com/signin-oidc"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `production rejects insecure provider endpoint origins`() {
        val configuration = KbffConfiguration().apply {
            oidc {
                authority = "https://identity.example.com"
                allowedEndpointOrigins = listOf("http://keys.example.com")
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `production rejects insecure proxy targets`() {
        val configuration = KbffConfiguration().apply {
            proxy {
                endpoint("/api", "http://api.example.com")
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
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
}