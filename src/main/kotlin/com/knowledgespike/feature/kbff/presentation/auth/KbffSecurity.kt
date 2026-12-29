package com.knowledgespike.feature.kbff.presentation.auth

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.SecurityConfiguration
import com.knowledgespike.feature.kbff.domain.util.constantTimeEquals
import com.knowledgespike.feature.kbff.presentation.route.KbffSessionCapturePhase
import com.knowledgespike.feature.kbff.presentation.route.installKbffRefreshSessionBridge
import com.knowledgespike.feature.kbff.presentation.route.resolveSessionForCsrfValidation
import com.knowledgespike.feature.kbff.presentation.route.validateKbffSessionConfiguration
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.plugins.hsts.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.sessions.*
import io.ktor.util.AttributeKey
import io.ktor.util.pipeline.PipelinePhase
import io.ktor.utils.io.InternalAPI
import org.slf4j.LoggerFactory

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.auth.KbffSecurity")
internal val CSRF_CONFIGURATION = AttributeKey<SecurityConfiguration>("KbffCsrfConfiguration")
private val KbffCsrfPhase = PipelinePhase("KbffCsrfProtection")

/**
 * Adds the configured CSP alongside existing policies, preserving recognized framing
 * restrictions visible at send time. Other headers are defaults: Ktor's response headers
 * are append-only, so the host must prevent conflicting existing or later values and verify
 * the final headers after all plugins and any reverse proxy have run.
 *
 * When deployed behind a TLS-terminating reverse proxy, install Ktor's `ForwardedHeaders` or
 * `XForwardedHeaders` plugin only when the proxy strips untrusted forwarding headers, and configure
 * `useLastProxy()` or `skipKnownProxies(...)` rather than trusting the leftmost `X-Forwarded-For`
 * value so `HSTS` and login rate limiting cannot be spoofed by clients.
 */
@Suppress("unused")
fun Application.installKbffSecurityHeaders(configuration: KbffConfiguration) {
    val security = configuration.snapshot().apply { validate() }.security

    if (security.hsts) {
        install(HSTS) {
            includeSubDomains = security.hstsIncludeSubdomains
        }
    }

    sendPipeline.intercept(ApplicationSendPipeline.Before) {
        val existingCsps = call.response.headers.values("Content-Security-Policy").orEmpty()
        if (security.csp.isNotEmpty() && security.csp !in existingCsps) {
            call.response.header("Content-Security-Policy", security.csp)
        }
        if (security.frameOptions.isNotEmpty() && call.response.headers["X-Frame-Options"] == null) {
            call.response.header("X-Frame-Options", security.frameOptions)
        }
        if (security.csp.isNotEmpty()) {
            val framePolicy = when (call.response.headers.values("X-Frame-Options").orEmpty().singleOrNull()?.trim()?.uppercase()) {
                "DENY" -> "frame-ancestors 'none'"
                "SAMEORIGIN" -> "frame-ancestors 'self'"
                else -> null
            }
            if (framePolicy != null) {
                val updatedCsps = call.response.headers.values("Content-Security-Policy").orEmpty()
                val alreadyEnforced = updatedCsps.any { policy ->
                    policy.split(';').any { directive -> directive.trim().equals(framePolicy, ignoreCase = true) }
                }
                if (!alreadyEnforced) {
                    call.response.header("Content-Security-Policy", framePolicy)
                }
            }
        }
        if (security.contentTypeOptions.isNotEmpty() && call.response.headers["X-Content-Type-Options"] == null) {
            call.response.header("X-Content-Type-Options", security.contentTypeOptions)
        }
        security.permissionsPolicy?.let {
            if (it.isNotEmpty() && call.response.headers["Permissions-Policy"] == null) {
                call.response.header("Permissions-Policy", it)
            }
        }
        if (call.response.headers["Referrer-Policy"] == null) {
            call.response.header("Referrer-Policy", "strict-origin-when-cross-origin")
        }
    }
}

@OptIn(InternalAPI::class)
fun Application.installKbffCsrfProtection(configuration: KbffConfiguration) {
    val snapshotConfig = configuration.snapshot().apply { validate() }
    val security = snapshotConfig.security
    if (attributes.getOrNull(SessionProvidersKey) != null) {
        validateKbffSessionConfiguration(this, snapshotConfig)
    } else if (snapshotConfig.isProduction) {
        monitor.subscribe(ApplicationStarted) {
            validateKbffSessionConfiguration(this, snapshotConfig)
        }
    }
    installKbffRefreshSessionBridge()
    synchronized(attributes) {
        val existing = attributes.getOrNull(CSRF_CONFIGURATION)
        require(existing == null || existing == security) { "Conflicting KBFF CSRF configurations" }
        if (existing != null) return
        attributes.put(CSRF_CONFIGURATION, security)
    }
    insertPhaseAfter(KbffSessionCapturePhase, KbffCsrfPhase)
    intercept(KbffCsrfPhase) {
        if (!security.enableCsrf) return@intercept
        if (call.request.httpMethod in setOf(HttpMethod.Get, HttpMethod.Head, HttpMethod.Options)) return@intercept
        if (this@installKbffCsrfProtection.pluginOrNull(Sessions) == null) return@intercept
        val session = try {
            call.resolveSessionForCsrfValidation()
        } catch (_: IllegalStateException) {
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respond(HttpStatusCode.Forbidden, "CSRF verification failed")
            finish()
            return@intercept
        }
        if (session != null && !call.verifyCsrfToken(security, session)) {
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respond(HttpStatusCode.Forbidden, "CSRF verification failed")
            finish()
        }
    }
}

/**
 * Verifies the presence of a custom CSRF header for non-GET requests.
 */
fun ApplicationCall.verifyCsrfToken(configuration: KbffConfiguration): Boolean = verifyCsrfToken(configuration.security)

internal suspend fun ApplicationCall.verifyCsrfTokenSuspend(security: SecurityConfiguration): Boolean =
    verifyCsrfToken(security, resolveSessionForCsrfValidation())

internal fun ApplicationCall.verifyCsrfToken(security: SecurityConfiguration): Boolean {
    return verifyCsrfToken(security, sessions.get<KbffSession>())
}

internal fun ApplicationCall.verifyCsrfToken(security: SecurityConfiguration, session: KbffSession?): Boolean {

    if (!security.enableCsrf) {
        return true
    }

    if (request.httpMethod == HttpMethod.Get || request.httpMethod == HttpMethod.Head || request.httpMethod == HttpMethod.Options) {
        return true
    }

    val csrfHeaders = request.headers.getAll(security.csrfHeaderName).orEmpty()
    if (csrfHeaders.size != 1) {
        logger.warn(
            "CSRF verification failed: header count: {}, session token present: {}",
            csrfHeaders.size,
            !session?.csrfToken.isNullOrBlank()
        )
        return false
    }
    val csrfHeader = csrfHeaders.single()
    val sessionCsrf = session?.csrfToken

    val matches = csrfHeader.isNotBlank() &&
        !sessionCsrf.isNullOrBlank() &&
        constantTimeEquals(sessionCsrf, csrfHeader)
    if (!matches) {
        logger.warn(
            "CSRF verification failed: header present: {}, session token present: {}, match: {}",
            csrfHeader.isNotBlank(),
            !sessionCsrf.isNullOrBlank(),
            false
        )
        return false
    }
    return true
}
