package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.*
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.sessions.*
import java.net.URI

/**
 * Normalizes the return URL by ensuring it does not point to a callback path.
 * If the provided return URL is null or matches the callback path, a fallback URL
 * is generated using the provided scheme, host, and port.
 *
 * @param returnUrl The candidate return URL that should be evaluated and potentially
 *        replaced with a normalized version. Can be null.
 * @param host The hostname to use for generating the fallback URL if normalization is required.
 * @param port The port to use for generating the fallback URL if normalization is required.
 * @param callbackPath The path of the callback endpoint used to determine if the
 *        candidate return URL should be replaced with a fallback URL.
 * @param scheme The scheme (protocol) to use for generating the fallback URL if
 *        normalization is required. Defaults to "http".
 * @return The normalized return URL. The original return URL is returned if it does not
 *         match the callback path and is non-null. Otherwise, the fallback URL is returned.
 */
internal fun normalizeReturnUrl(
    returnUrl: String?,
    callbackPath: String
): String {
    val fallback = "/"
    val candidate = returnUrl?.trim().orEmpty()
    if (candidate.isEmpty()) {
        return fallback
    }

    if (!isAllowedRelativeReturnUrl(candidate)) {
        return fallback
    }

    val uri = runCatching { URI(candidate) }.getOrNull() ?: return fallback
    if (isCallbackUrl(uri.path.orEmpty(), callbackPath)) {
        return fallback
    }

    return URI(null, null, uri.path, uri.query, null).toString()
}

internal fun isUnsafeReturnUrl(returnUrl: String?, callbackPath: String): Boolean {
    val sanitized = normalizeReturnUrl(returnUrl, callbackPath)
    val raw = returnUrl?.trim().orEmpty()
    return raw.isNotEmpty() && sanitized == "/" && raw != "/"
}

private fun isAllowedRelativeReturnUrl(returnUrl: String): Boolean {
    if (!returnUrl.startsWith("/") || returnUrl.startsWith("//")) {
        return false
    }

    val uri = runCatching { URI(returnUrl) }.getOrNull() ?: return false
    if (uri.scheme != null || uri.authority != null) {
        return false
    }

    return true
}


private fun isCallbackUrl(returnUrl: String, callbackPath: String): Boolean {
    if (returnUrl == callbackPath) {
        return true
    }

    return runCatching {
        URI(returnUrl).path == callbackPath
    }.getOrDefault(false)
}

internal suspend fun ApplicationCall.requireAuthenticatedSession(
    requireUnexpiredAccessToken: Boolean = true
): KbffSession? {
    val session = sessions.get<KbffSession>()
    val hasServerSideSession = try {
        sessionId<KbffSession>() != null
    } catch (_: IllegalStateException) {
        false
    }
    if (session == null || !hasServerSideSession) {
        respondUnauthorized()
        return null
    }

    val now = System.currentTimeMillis()
    val invalidSession = session.isExpired(now) ||
        session.accessToken.isNullOrBlank() ||
        (requireUnexpiredAccessToken && (session.expiresAt == null || session.expiresAt <= now))
    if (invalidSession) {
        sessions.clear<KbffSession>()
        respondUnauthorized()
        return null
    }
    val activeSession = session.copy(lastAccessedAt = now)
    sessions.set(activeSession)
    return activeSession
}

internal suspend fun ApplicationCall.respondUnauthorized() {
    respond(HttpStatusCode.Unauthorized)
}

internal suspend fun ApplicationCall.respondCsrfRejected() {
    respond(HttpStatusCode.Forbidden, KbffErrorResponse("forbidden", "Missing or invalid CSRF header"))
}

internal suspend fun ApplicationCall.respondOidcError(error: OidcFlowError) {
    val (status, code, message) = when (error) {
        is NetworkError -> Triple(HttpStatusCode.BadGateway, "oidc_network_failure", "Authentication provider is unavailable")
        is MetadataUnavailableError -> Triple(HttpStatusCode.BadGateway, "oidc_metadata_unavailable", "Authentication provider is unavailable")
        is InvalidTokenResponseError -> Triple(HttpStatusCode.Unauthorized, "authentication_failed", "Authentication failed")
        is ParseValidationError -> Triple(HttpStatusCode.BadRequest, "oidc_parse_validation_failure", "Authentication response is invalid")
        is ValidationError -> Triple(HttpStatusCode.BadRequest, "oidc_validation_failure", "Authentication could not be validated")
    }
    respond(status, KbffErrorResponse(code, message))
}