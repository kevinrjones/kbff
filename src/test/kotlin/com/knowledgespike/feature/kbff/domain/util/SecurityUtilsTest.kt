package com.knowledgespike.feature.kbff.domain.util

import org.junit.jupiter.api.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecurityUtilsTest {
    @Test
    fun `constantTimeEquals matches equal strings including empty and multi-byte UTF-8`() {
        assertTrue(constantTimeEquals("", ""))
        assertTrue(constantTimeEquals("abc-123", "abc-123"))
        assertTrue(constantTimeEquals("tökén-éàü-🔑", "tökén-éàü-🔑"))
    }

    @Test
    fun `constantTimeEquals rejects unequal, different-length, and null strings`() {
        assertFalse(constantTimeEquals("abc-123", "abc-124"))
        assertFalse(constantTimeEquals("short", "much-longer-token"))
        assertFalse(constantTimeEquals("tökén-é", "tökén-è"))
        assertFalse(constantTimeEquals(null, "token"))
        assertFalse(constantTimeEquals("token", null))
        assertFalse(constantTimeEquals(null, null))
    }

    @Test
    fun `loadCombinedTrustManager returns X509ExtendedTrustManager that enforces SAN hostname verification on SSLSocket and SSLEngine`(
        @org.junit.jupiter.api.io.TempDir tempDir: java.nio.file.Path
    ) {
        val keystoreFile = tempDir.resolve("test.p12")
        val certPemFile = tempDir.resolve("test-cert.pem")
        val keytool = java.nio.file.Paths.get(System.getProperty("java.home"), "bin", "keytool").toString()
        check(
            ProcessBuilder(
                keytool, "-genkeypair", "-alias", "srv", "-keyalg", "RSA", "-keysize", "2048",
                "-sigalg", "SHA256withRSA", "-dname", "CN=localhost", "-ext", "SAN=dns:localhost",
                "-validity", "2", "-storetype", "PKCS12", "-keystore", keystoreFile.toString(), "-storepass", "changeit"
            ).start().waitFor() == 0
        )
        check(
            ProcessBuilder(
                keytool, "-exportcert", "-rfc", "-alias", "srv",
                "-keystore", keystoreFile.toString(), "-storepass", "changeit", "-file", certPemFile.toString()
            ).start().waitFor() == 0
        )

        val keyStore = java.security.KeyStore.getInstance("PKCS12").apply {
            java.nio.file.Files.newInputStream(keystoreFile).use { load(it, "changeit".toCharArray()) }
        }
        val certChain = arrayOf(keyStore.getCertificate("srv") as java.security.cert.X509Certificate)
        val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore, "changeit".toCharArray())
        }
        val serverSslContext = javax.net.ssl.SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, null)
        }

        val trustManager = loadCombinedTrustManager(certPemFile.toString())
        val configHelperTm = com.knowledgespike.feature.kbff.domain.model.KbffConfiguration().apply {
            environment(isProduction = false)
            oidc { sslCertificatePath = certPemFile.toString() }
        }.createOidcTrustManager()
        kotlin.test.assertNotNull(configHelperTm)

        // 1. SSLEngine with mismatched peerHost ("wrong.example.com") and endpointIdentificationAlgorithm = "HTTPS"
        val mismatchedEngine = serverSslContext.createSSLEngine("wrong.example.com", 8443).apply {
            useClientMode = true
            sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        }
        kotlin.test.assertFailsWith<java.security.cert.CertificateException> {
            trustManager.checkServerTrusted(certChain, "RSA", mismatchedEngine)
        }

        // 2. Real loopback TLS handshake over SSLSocket to 127.0.0.1 (cert only has DNS:localhost, not IP:127.0.0.1)
        val serverSocket = (serverSslContext.serverSocketFactory.createServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
            as javax.net.ssl.SSLServerSocket)
        val acceptThread = Thread {
            try {
                (serverSocket.accept() as javax.net.ssl.SSLSocket).use { accepted ->
                    accepted.startHandshake()
                }
            } catch (_: Exception) {
                // Expected handshake failure from client rejection
            }
        }.apply { isDaemon = true; start() }
        try {
            val clientFactory = createSslSocketFactory(trustManager)
            kotlin.test.assertFailsWith<javax.net.ssl.SSLHandshakeException> {
                (clientFactory.createSocket("127.0.0.1", serverSocket.localPort) as javax.net.ssl.SSLSocket).use { clientSocket ->
                    clientSocket.startHandshake()
                }
            }
        } finally {
            serverSocket.close()
            acceptThread.join(2_000)
        }
    }
}
