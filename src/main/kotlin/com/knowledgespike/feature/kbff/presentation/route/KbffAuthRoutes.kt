package com.knowledgespike.feature.kbff.presentation.route

import arrow.core.getOrElse
import com.knowledgespike.feature.kbff.domain.model.KbffClaim
import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffErrorResponse
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.isExpired
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.presentation.auth.verifyCsrfToken
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.util.AttributeKey
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.slf4j.LoggerFactory

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.route.KbffAuthRoutes")
private val KTOR_SESSION_ID_ATTRIBUTE = AttributeKey<String>("SessionId")

fun Route.kbffAuthRoutes(
    oidcService: OidcService,
    configuration: KbffConfiguration,
    loginPath: String = "/bff/login",
    callbackPath: String = "/signin-oidc",
    logoutPath: String = "/bff/logout",
    sessionStorage: KbffSessionStorage? = null
) {

    route(loginPath) {
        get {
            if (sessionStorage == null || !call.hasServerSideKbffSessionProvider()) {
                logger.error("Refusing login because server-side KBFF session storage is not configured")
                call.respondSessionConfigurationError()
                return@get
            }

            val requestedReturnUrl = call.parameters["returnUrl"]
            if (isUnsafeReturnUrl(requestedReturnUrl, callbackPath)) {
                logger.warn("Rejected unsafe returnUrl during login")
            }
            val returnUrl = normalizeReturnUrl(
                returnUrl = requestedReturnUrl,
                callbackPath = callbackPath
            )
            logger.debug("Handling login request, returnUrl: {}", returnUrl)
            val state = oidcService.generateState()
            val nonce = oidcService.generateNonce()
            val codeVerifier = oidcService.generateCodeVerifier()
            val codeChallenge = oidcService.generateCodeChallenge(codeVerifier)
            val now = System.currentTimeMillis()

            val initialSession = KbffSession(
                sessionId = java.util.UUID.randomUUID().toString(),
                createdAt = now,
                lastAccessedAt = now,
                state = state,
                nonce = nonce,
                codeVerifier = codeVerifier,
                returnUrl = returnUrl,
                csrfToken = oidcService.generateState()
            )
            call.sessions.set(initialSession)

            val authUrl =
                when (val authorizationResult = oidcService.getAuthorizationUrl(state, nonce, codeChallenge)) {
                    is arrow.core.Either.Left -> {
                        call.respondOidcError(authorizationResult.value)
                        return@get
                    }

                    is arrow.core.Either.Right -> authorizationResult.value
                }
            call.respondRedirect(authUrl)
        }
    }

    route(callbackPath) {
        get {
            val code = call.parameters["code"]
            val state = call.parameters["state"]
            val session = call.sessions.get<KbffSession>()

            logger.debug("Handling callback request, state: {}", state)

            if (
                code == null || state == null || session == null || state != session.state ||
                session.nonce.isNullOrBlank() || session.isExpired()
            ) {
                logger.warn(
                    "Invalid callback or session. code: {}, state: {}, session exists: {}, state match: {}",
                    code != null, state != null, session != null, state == session?.state
                )
                call.respond(
                    HttpStatusCode.BadRequest,
                    KbffErrorResponse("invalid_request", "Invalid callback or session")
                )
                return@get
            }

            val codeVerifier = session.codeVerifier
            if (codeVerifier == null) {
                logger.error("Missing code verifier in session for state: {}", state)
                call.respond(
                    HttpStatusCode.BadRequest,
                    KbffErrorResponse("invalid_session", "Missing code verifier in session")
                )
                return@get
            }

            val transportSessionId = call.kbffSessionTransportId()
            val configuredStorage = sessionStorage
            if (transportSessionId.isNullOrBlank() || configuredStorage == null) {
                logger.error("Refusing callback because server-side KBFF session storage is not configured")
                call.respondSessionConfigurationError()
                return@get
            }

            when (configuredStorage.readSession(transportSessionId)) {
                is arrow.core.Either.Left -> {
                    logger.error("Refusing callback because its session ID is not present in the configured store")
                    call.respondSessionConfigurationError()
                    return@get
                }

                is arrow.core.Either.Right -> Unit
            }

            val updatedSession =
                when (val tokenResult = oidcService.exchangeCodeForTokens(code, codeVerifier, session)) {
                    is arrow.core.Either.Left -> {
                        logger.error("Token exchange failed for state: {}", state)
                        call.respondOidcError(tokenResult.value)
                        return@get
                    }

                    is arrow.core.Either.Right -> tokenResult.value
                }

            val finalSession = if (updatedSession.accessToken != null) {
                val userInfoClaims = oidcService.getUserInfoClaims(updatedSession.accessToken).getOrElse { emptyList() }
                updatedSession.copy(userInfoClaims = userInfoClaims, csrfToken = oidcService.generateState())
            } else {
                updatedSession.copy(csrfToken = oidcService.generateState())
            }

            val redirectUrl = normalizeReturnUrl(
                returnUrl = session.returnUrl,
                callbackPath = callbackPath
            )
            logger.info("Successfully authenticated user, redirecting to: {}", redirectUrl)
            configuredStorage.invalidate(transportSessionId)
            call.attributes.remove(KTOR_SESSION_ID_ATTRIBUTE)
            call.sessions.set(finalSession)
            call.respondRedirect(redirectUrl)
        }
    }

    route(logoutPath) {
        get {
            logger.debug("Handling GET logout request")
            val session = call.sessions.get<KbffSession>()
            val sidParam = call.parameters["sid"]
            // Validate CSRF via query parameter match
            if (session != null && (sidParam.isNullOrBlank() || sidParam != session.csrfToken)) {
                logger.warn("Logout failed: Missing or mismatched sid parameter")
                call.respond(HttpStatusCode.Forbidden, KbffErrorResponse("forbidden", "Missing or mismatched logout sid"))
                return@get
            }
            val logoutUrl = when (val logoutResult = oidcService.getLogoutUrl(session?.idToken)) {
                is arrow.core.Either.Left -> {
                    call.sessions.clear<KbffSession>()
                    call.respondOidcError(logoutResult.value)
                    return@get
                }
                is arrow.core.Either.Right -> logoutResult.value
            }
            logger.info("Logging out user via GET, session exists: {}", session != null)
            call.sessions.clear<KbffSession>()
            if (logoutUrl != null) {
                call.respondRedirect(logoutUrl)
            } else {
                call.respondRedirect("/")
            }
        }
        post {
            logger.debug("Handling logout request")
            if (!call.verifyCsrfToken(configuration)) {
                logger.warn("Logout failed: Missing or invalid CSRF header")
                call.respond(HttpStatusCode.Forbidden, KbffErrorResponse("forbidden", "Missing or invalid CSRF header"))
                return@post
            }
            val session = call.sessions.get<KbffSession>()
            val logoutUrl = when (val logoutResult = oidcService.getLogoutUrl(session?.idToken)) {
                is arrow.core.Either.Left -> {
                    call.sessions.clear<KbffSession>()
                    call.respondOidcError(logoutResult.value)
                    return@post
                }

                is arrow.core.Either.Right -> logoutResult.value
            }
            logger.info("Logging out user, session exists: {}", session != null)
            call.sessions.clear<KbffSession>()
            if (logoutUrl != null) {
                call.respondRedirect(logoutUrl)
            } else {
                call.respondRedirect("/")
            }
        }
    }

    route("/bff/user") {
        get {
            val session = call.requireAuthenticatedSession() ?: return@get
            call.response.headers.append(HttpHeaders.CacheControl, "no-store")

            val mergedClaims = (session.claims + session.userInfoClaims).distinctBy { it.type to it.value }
            val logoutUrlClaim = KbffClaim("bff:logout_url", "$logoutPath?sid=${session.csrfToken}")
            val claimsArray = buildJsonObject {
                put("claims", buildJsonArray {
                    (mergedClaims + logoutUrlClaim).forEach { claim ->
                        add(buildJsonObject {
                            put("type", claim.type)
                            put("value", claim.value)
                            put("valueType", claim.valueType)
                        })
                    }
                })
                put("csrfToken", session.csrfToken)
            }
            call.respond(claimsArray)
        }
    }
}

private fun ApplicationCall.hasServerSideKbffSessionProvider(): Boolean =
    try {
        sessionId<KbffSession>()
        true
    } catch (_: IllegalStateException) {
        false
    }

private fun ApplicationCall.kbffSessionTransportId(): String? =
    try {
        sessionId<KbffSession>()
    } catch (_: IllegalStateException) {
        null
    }

private suspend fun ApplicationCall.respondSessionConfigurationError() {
    respond(
        HttpStatusCode.InternalServerError,
        KbffErrorResponse("session_configuration_error", "Server-side session storage is required")
    )
}
