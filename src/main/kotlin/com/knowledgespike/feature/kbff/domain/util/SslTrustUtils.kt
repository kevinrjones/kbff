package com.knowledgespike.feature.kbff.domain.util

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import java.io.File
import java.net.InetAddress
import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * Creates a combined [X509ExtendedTrustManager] for the OIDC identity provider when
 * `oidc.sslCertificatePath` is configured, or returns `null` when using the JVM default trust store.
 *
 * Configure this trust manager only on a dedicated OIDC `HttpClient` passed to `OidcService`; keep a
 * separate `HttpClient` instance for `kbffProxyRoutes` so private OIDC CA anchors are not trusted
 * for upstream API proxy connections.
 */
fun KbffConfiguration.createOidcTrustManager(): X509ExtendedTrustManager? =
    oidc.sslCertificatePath?.takeIf { it.isNotBlank() }?.let(::loadCombinedTrustManager)

/**
 * Loads one or more X.509 certificates from [certPath] and returns a combined [X509ExtendedTrustManager]
 * that trusts both the JVM default trust anchors and the custom certificate(s) while preserving full
 * JSSE `Socket` and `SSLEngine` hostname/SAN verification.
 *
 * Fails fast with [IllegalStateException] if the file does not exist, cannot be read, or does not
 * contain valid X.509 certificate data.
 */
internal fun loadCombinedTrustManager(certPath: String): X509ExtendedTrustManager {
    val file = File(certPath)
    if (!file.isFile || !file.canRead()) {
        throw IllegalStateException("oidc.sslCertificatePath '$certPath' does not exist or is not readable.")
    }

    val certificates = try {
        val certificateFactory = CertificateFactory.getInstance("X.509")
        file.inputStream().use { input ->
            certificateFactory.generateCertificates(input).filterIsInstance<X509Certificate>()
        }
    } catch (e: Exception) {
        throw IllegalStateException("Failed to parse X.509 certificate(s) from oidc.sslCertificatePath '$certPath'.", e)
    }

    if (certificates.isEmpty()) {
        throw IllegalStateException("oidc.sslCertificatePath '$certPath' does not contain any X.509 certificates.")
    }

    val defaultTrustManager = defaultX509TrustManager()
    val customKeyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        certificates.forEachIndexed { index, cert ->
            setCertificateEntry("kbff-custom-cert-$index", cert)
        }
    }
    val customTrustManager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).run {
        init(customKeyStore)
        trustManagers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()
            ?: throw IllegalStateException("Failed to initialize X509ExtendedTrustManager for oidc.sslCertificatePath '$certPath'.")
    }

    return object : X509ExtendedTrustManager() {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            try {
                customTrustManager.checkClientTrusted(chain, authType)
            } catch (_: CertificateException) {
                defaultTrustManager.checkClientTrusted(chain, authType)
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            try {
                customTrustManager.checkClientTrusted(chain, authType, socket)
            } catch (_: CertificateException) {
                defaultTrustManager.checkClientTrusted(chain, authType, socket)
            }
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            try {
                customTrustManager.checkClientTrusted(chain, authType, engine)
            } catch (_: CertificateException) {
                defaultTrustManager.checkClientTrusted(chain, authType, engine)
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            try {
                customTrustManager.checkServerTrusted(chain, authType)
            } catch (_: CertificateException) {
                defaultTrustManager.checkServerTrusted(chain, authType)
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) {
            ensureSocketEndpointIdentification(socket)
            try {
                customTrustManager.checkServerTrusted(chain, authType, socket)
            } catch (_: CertificateException) {
                defaultTrustManager.checkServerTrusted(chain, authType, socket)
            }
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) {
            ensureEngineEndpointIdentification(engine)
            try {
                customTrustManager.checkServerTrusted(chain, authType, engine)
            } catch (_: CertificateException) {
                defaultTrustManager.checkServerTrusted(chain, authType, engine)
            }
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> =
            defaultTrustManager.acceptedIssuers + customTrustManager.acceptedIssuers
    }
}

private fun ensureSocketEndpointIdentification(socket: Socket?) {
    val sslSocket = socket as? SSLSocket ?: return
    if (sslSocket.sslParameters.endpointIdentificationAlgorithm.isNullOrEmpty()) {
        sslSocket.sslParameters = sslSocket.sslParameters.apply {
            endpointIdentificationAlgorithm = "HTTPS"
        }
    }
}

private fun ensureEngineEndpointIdentification(engine: SSLEngine?) {
    if (engine == null || engine.peerHost == null) return
    if (engine.sslParameters.endpointIdentificationAlgorithm.isNullOrEmpty()) {
        engine.sslParameters = engine.sslParameters.apply {
            endpointIdentificationAlgorithm = "HTTPS"
        }
    }
}

internal fun createSslSocketFactory(trustManager: X509TrustManager? = null): SSLSocketFactory {
    val sslContext = SSLContext.getInstance("TLS").apply {
        init(null, trustManager?.let { arrayOf(it) }, null)
    }
    val delegate = sslContext.socketFactory
    return object : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        private fun Socket.requireHostnameVerification(): Socket = apply {
            check(this is SSLSocket) { "TLS socket required" }
            sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        }

        override fun createSocket(): Socket = delegate.createSocket().requireHostnameVerification()
        override fun createSocket(host: String, port: Int): Socket =
            delegate.createSocket(host, port).requireHostnameVerification()
        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
            delegate.createSocket(host, port, localHost, localPort).requireHostnameVerification()
        override fun createSocket(host: InetAddress, port: Int): Socket =
            delegate.createSocket(host, port).requireHostnameVerification()
        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
            delegate.createSocket(address, port, localAddress, localPort).requireHostnameVerification()
        override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean): Socket =
            delegate.createSocket(socket, host, port, autoClose).requireHostnameVerification()
    }
}

private fun defaultX509TrustManager(): X509ExtendedTrustManager {
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(null as KeyStore?)
    }
    return tmf.trustManagers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()
        ?: throw IllegalStateException("No default X509ExtendedTrustManager available.")
}
