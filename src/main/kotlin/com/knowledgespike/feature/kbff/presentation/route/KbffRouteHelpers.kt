package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.*
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.sessions.*
import io.ktor.utils.io.InternalAPI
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
    callbackPath: String,
    disallowedPaths: Collection<String> = emptyList()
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
    val rawPath = uri.rawPath ?: return fallback
    val decodedPath = uri.path ?: return fallback
    if (!isSafeRelativePath(rawPath, decodedPath)) {
        return fallback
    }

    val blockedPaths = buildList {
        add(callbackPath)
        addAll(disallowedPaths)
    }
    if (isDisallowedReturnPath(decodedPath, blockedPaths)) {
        return fallback
    }

    val rawQuery = uri.rawQuery
    if (rawQuery != null && rawQuery.any { it.isISOControl() }) {
        return fallback
    }

    val sanitized = if (rawQuery != null) "$rawPath?$rawQuery" else rawPath
    if (!sanitized.startsWith("/") || sanitized.startsWith("//") || sanitized.startsWith("/\\")) {
        return fallback
    }
    return sanitized
}

internal fun isUnsafeReturnUrl(
    returnUrl: String?,
    callbackPath: String,
    disallowedPaths: Collection<String> = emptyList()
): Boolean {
    val sanitized = normalizeReturnUrl(returnUrl, callbackPath, disallowedPaths)
    val raw = returnUrl?.trim().orEmpty()
    return raw.isNotEmpty() && sanitized == "/" && raw != "/"
}

private fun isAllowedRelativeReturnUrl(returnUrl: String): Boolean {
    if (returnUrl.any { it.isISOControl() } || returnUrl.contains('\\')) {
        return false
    }
    if (!returnUrl.startsWith("/") || returnUrl.startsWith("//")) {
        return false
    }

    val uri = runCatching { URI(returnUrl) }.getOrNull() ?: return false
    if (uri.scheme != null || uri.authority != null || uri.rawAuthority != null || uri.host != null || uri.userInfo != null) {
        return false
    }

    return true
}

private fun isSafeRelativePath(rawPath: String, decodedPath: String): Boolean {
    if (!rawPath.startsWith("/") || rawPath.startsWith("//")) {
        return false
    }
    val lowerRaw = rawPath.lowercase()
    if (lowerRaw.contains("%2f") || lowerRaw.contains("%5c") || rawPath.contains('\\')) {
        return false
    }
    if (!decodedPath.startsWith("/") || decodedPath.startsWith("//") || decodedPath.startsWith("/\\")) {
        return false
    }
    if (decodedPath.contains('\\') || decodedPath.any { it.isISOControl() }) {
        return false
    }
    return true
}

private fun isDisallowedReturnPath(candidatePath: String, disallowedPaths: Collection<String>): Boolean {
    val normalizedCandidate = normalizePathForComparison(candidatePath)
    return disallowedPaths.any { disallowed ->
        val disallowedPath = runCatching { URI(disallowed).path }.getOrNull()?.takeIf { it.isNotBlank() } ?: disallowed
        normalizedCandidate == normalizePathForComparison(disallowedPath)
    }
}

private fun normalizePathForComparison(path: String): String {
    val segments = mutableListOf<String>()
    for (rawSegment in path.split('/')) {
        val segment = rawSegment.substringBefore(';')
        when (segment) {
            "", "." -> continue
            ".." -> if (segments.isNotEmpty()) segments.removeAt(segments.lastIndex)
            else -> segments.add(segment)
        }
    }
    return if (segments.isEmpty()) "/" else "/" + segments.joinToString("/")
}

@OptIn(InternalAPI::class)
internal fun ApplicationCall.resolveKbffSessionProvider(): SessionProvider<KbffSession>? {
    val provider = application.attributes.getOrNull(SessionProvidersKey)
        ?.singleOrNull { it.type == KbffSession::class }
        ?: return null
    @Suppress("UNCHECKED_CAST")
    return provider as SessionProvider<KbffSession>
}

@OptIn(InternalAPI::class)
internal fun ApplicationCall.resolveKbffSessionTracker(): SessionTrackerById<KbffSession>? {
    val provider = resolveKbffSessionProvider() ?: return null
    @Suppress("UNCHECKED_CAST")
    return provider.tracker as? SessionTrackerById<KbffSession>
}

internal fun ApplicationCall.hasServerSideKbffSessionProvider(): Boolean =
    resolveKbffSessionTracker() != null

internal fun ApplicationCall.resolveKbffTransportSessionId(): String? {
    val provider = resolveKbffSessionProvider() ?: return null
    if (provider.tracker !is SessionTrackerById<*>) return null
    return try {
        provider.transport.receive(this)
    } catch (_: Exception) {
        null
    }?.takeIf { it.isNotBlank() }
}

internal suspend fun ApplicationCall.requireAuthenticatedSession(
    requireUnexpiredAccessToken: Boolean = true
): KbffSession? {
    val session = sessions.get<KbffSession>()
    val transportId = resolveKbffTransportSessionId()
    if (session == null || transportId == null) {
        respondUnauthorized()
        return null
    }

    val now = System.currentTimeMillis()
    val invalidSession = !session.hasValidSessionId() ||
        session.isExpired(now) ||
        session.accessToken.isNullOrBlank() ||
        (requireUnexpiredAccessToken && (session.expiresAt == null || session.expiresAt <= now))
    if (invalidSession) {
        sessions.clear<KbffSession>()
        respondUnauthorized()
        return null
    }
    return session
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