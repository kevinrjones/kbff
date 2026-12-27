package com.knowledgespike.feature.kbff.presentation.auth

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.SecurityConfiguration
import com.knowledgespike.feature.kbff.domain.util.constantTimeEquals
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.plugins.hsts.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.sessions.*
import org.slf4j.LoggerFactory

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.auth.KbffSecurity")

/**
 * Installs recommended security headers based on the provided configuration.
 */
@Suppress("unused")
fun Application.installKbffSecurityHeaders(configuration: KbffConfiguration) {
    val security = configuration.security

    if (security.hsts) {
        install(HSTS) {
            includeSubDomains = security.hstsIncludeSubdomains
        }
    }

    intercept(ApplicationCallPipeline.Plugins) {
        call.response.pipeline.intercept(ApplicationSendPipeline.Before) {
            if (security.csp.isNotEmpty() && call.response.headers["Content-Security-Policy"] == null) {
                call.response.header("Content-Security-Policy", security.csp)
            }
            if (security.frameOptions.isNotEmpty() && call.response.headers["X-Frame-Options"] == null) {
                call.response.header("X-Frame-Options", security.frameOptions)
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
}

fun Application.installKbffCsrfProtection(configuration: KbffConfiguration) {
    intercept(ApplicationCallPipeline.Plugins) {
        if (call.sessions.get<KbffSession>() != null && !call.verifyCsrfToken(configuration)) {
            call.respond(HttpStatusCode.Forbidden, "CSRF verification failed")
            finish()
        }
    }
}

/**
 * Verifies the presence of a custom CSRF header for non-GET requests.
 */
fun ApplicationCall.verifyCsrfToken(configuration: KbffConfiguration): Boolean = verifyCsrfToken(configuration.security)

internal fun ApplicationCall.verifyCsrfToken(security: SecurityConfiguration): Boolean {

    if (!security.enableCsrf) {
        return true
    }

    if (request.httpMethod == HttpMethod.Get || request.httpMethod == HttpMethod.Head || request.httpMethod == HttpMethod.Options) {
        return true
    }

    val csrfHeader = request.headers[security.csrfHeaderName]
    val session = sessions.get<KbffSession>()
    val sessionCsrf = session?.csrfToken

    val matches = !csrfHeader.isNullOrBlank() &&
        !sessionCsrf.isNullOrBlank() &&
        constantTimeEquals(sessionCsrf, csrfHeader)
    if (!matches) {
        logger.warn(
            "CSRF verification failed: header present: {}, session token present: {}, match: {}",
            !csrfHeader.isNullOrBlank(),
            !sessionCsrf.isNullOrBlank(),
            false
        )
        return false
    }
    return true
}
