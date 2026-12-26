package com.knowledgespike.feature.kbff.domain.util

import org.slf4j.LoggerFactory
import java.net.URI

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.domain.util.UriUtils")

object UriUtils {
    /**
     * Builds an authority-only URL (scheme://host[:port]/) from the provided components,
     * suppressing the port if it's the default for the given scheme.
     */
    fun buildAuthorityUrl(scheme: String, host: String, port: Int): String {
        val isStandardPort = isStandardPort(scheme, port)
        return if (isStandardPort) "$scheme://$host/" else "$scheme://$host:$port/"
    }

    /**
     * Checks if the given port is the standard port for the given scheme.
     */
    fun isStandardPort(scheme: String, port: Int): Boolean {
        return (scheme.equals("https", ignoreCase = true) && port == 443) ||
                (scheme.equals("http", ignoreCase = true) && port == 80)
    }

    /**
     * Returns the effective port for the URI, substituting 443 for https and 80 for http when omitted.
     */
    fun effectivePort(scheme: String, port: Int): Int = when {
        port >= 0 -> port
        scheme.equals("https", ignoreCase = true) -> 443
        scheme.equals("http", ignoreCase = true) -> 80
        else -> -1
    }

    /**
     * Checks whether [targetUrl] matches the exact normalized `(scheme, host, effectivePort)`
     * of at least one URL in [trustedTargetUrls], without re-encoding query strings or paths.
     */
    fun isTrustedInternalTarget(targetUrl: String, trustedTargetUrls: List<String>): Boolean {
        return try {
            val targetUri = URI(targetUrl)
            val targetScheme = targetUri.scheme?.lowercase() ?: return false
            val targetHost = targetUri.host?.lowercase() ?: return false
            if (targetScheme !in setOf("http", "https") || targetUri.rawUserInfo != null) return false
            val targetPort = effectivePort(targetScheme, targetUri.port)

            trustedTargetUrls.any { trusted ->
                val trustedUri = runCatching { URI(trusted) }.getOrNull() ?: return@any false
                val trustedScheme = trustedUri.scheme?.lowercase() ?: return@any false
                val trustedHost = trustedUri.host?.lowercase() ?: return@any false
                if (trustedUri.rawUserInfo != null) return@any false
                trustedScheme == targetScheme &&
                    trustedHost == targetHost &&
                    effectivePort(trustedScheme, trustedUri.port) == targetPort
            }
        } catch (e: Exception) {
            logger.warn("Failed to parse proxy target URL: {}", e::class.simpleName)
            false
        }
    }
}
