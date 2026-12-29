package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.*
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSessionStorage
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSnapshot
import com.knowledgespike.feature.kbff.domain.service.OidcService
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.sessions.*
import io.ktor.util.AttributeKey
import io.ktor.util.pipeline.PipelinePhase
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
internal const val MAX_RETURN_URL_LENGTH = 2048

internal fun normalizeReturnUrl(
    returnUrl: String?,
    callbackPath: String,
    disallowedPaths: Collection<String> = emptyList()
): String {
    val fallback = "/"
    val candidate = returnUrl?.trim().orEmpty()
    if (candidate.isEmpty() || candidate.length > MAX_RETURN_URL_LENGTH) {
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

internal val KbffOidcServiceKey = AttributeKey<OidcService>("KbffOidcService")
internal val KbffInitialRefreshSnapshotKey = AttributeKey<KbffRefreshSnapshot>("KbffInitialRefreshSnapshot")
internal val KbffObservedRefreshSnapshotKey = AttributeKey<KbffRefreshSnapshot>("KbffObservedRefreshSnapshot")
internal val KbffExplicitClearKey = AttributeKey<Boolean>("KbffExplicitSessionClear")
private val KbffStartedWhileClaimedKey = AttributeKey<Boolean>("KbffStartedWhileClaimed")
private val KbffRefreshBridgeInstalledKey = AttributeKey<Boolean>("KbffRefreshSessionBridgeInstalled")
internal val KbffSessionCapturePhase = PipelinePhase("KbffSessionCapture")
private val KbffSessionWriteBridgePhase = PipelinePhase("KbffSessionWriteBridge")

internal fun Application.installKbffRefreshSessionBridge() {
    synchronized(attributes) {
        if (attributes.getOrNull(KbffRefreshBridgeInstalledKey) == true) return
        attributes.put(KbffRefreshBridgeInstalledKey, true)
    }
    insertPhaseAfter(ApplicationCallPipeline.Plugins, KbffSessionCapturePhase)
    intercept(KbffSessionCapturePhase) {
        if (this@installKbffRefreshSessionBridge.pluginOrNull(Sessions) == null) return@intercept
        val transportId = call.resolveKbffTransportSessionId() ?: return@intercept
        val refreshStorage = call.resolveKbffSessionTracker()?.storage as? KbffRefreshSessionStorage
            ?: return@intercept
        val snapshot = refreshStorage.readRefreshSnapshot(transportId)
        if (snapshot != null) {
            call.attributes.put(KbffInitialRefreshSnapshotKey, snapshot)
        } else if (refreshStorage.readClaimedSessionSnapshot(transportId) != null) {
            call.attributes.put(KbffStartedWhileClaimedKey, true)
        }
    }
    sendPipeline.insertPhaseBefore(ApplicationSendPipeline.Before, KbffSessionWriteBridgePhase)
    sendPipeline.intercept(KbffSessionWriteBridgePhase) {
        call.flushConditionalKbffSessionWrite()
    }
}

private suspend fun ApplicationCall.flushConditionalKbffSessionWrite() {
    if (attributes.allKeys.none { it.name == "SessionKey" }) return
    val provider = resolveKbffSessionProvider() ?: return
    val tracker = provider.tracker as? SessionTrackerById<KbffSession> ?: return
    val refreshStorage = tracker.storage as? KbffRefreshSessionStorage ?: return
    val transportId = resolveKbffTransportSessionId() ?: return
    val explicitlyCleared = attributes.getOrNull(KbffExplicitClearKey) == true
    if (explicitlyCleared) return

    val startedWhileClaimed = attributes.getOrNull(KbffStartedWhileClaimedKey) == true
    if (refreshStorage.readClaimedSessionSnapshot(transportId) != null) {
        suppressKtorProviderBeforeSend(provider.name)
        return
    }

    val initialSnapshot = attributes.getOrNull(KbffInitialRefreshSnapshotKey)
    val observedSnapshot = attributes.getOrNull(KbffObservedRefreshSnapshotKey)
        ?: initialSnapshot
        ?: if (startedWhileClaimed) refreshStorage.readRefreshSnapshot(transportId) else null

    val currentSession = try {
        sessions.get<KbffSession>()
    } catch (_: Exception) {
        null
    }

    if (currentSession == null) {
        if (startedWhileClaimed && observedSnapshot != null) {
            suppressKtorProviderBeforeSend(provider.name)
        }
        return
    }

    if (observedSnapshot == null || !observedSnapshot.conditionalUpdateRequired) return

    val baselineSession = initialSnapshot?.let {
        runCatching { tracker.serializer.deserialize(it.value) }.getOrNull()
    }
    if (baselineSession != null && currentSession == baselineSession) return

    val authoritativeSession = runCatching { tracker.serializer.deserialize(observedSnapshot.value) }.getOrNull()
    val mergedSession = if (
        observedSnapshot !== initialSnapshot &&
        baselineSession != null &&
        authoritativeSession != null &&
        currentSession.refreshToken == baselineSession.refreshToken
    ) {
        currentSession.copy(
            accessToken = authoritativeSession.accessToken,
            refreshToken = authoritativeSession.refreshToken,
            idToken = authoritativeSession.idToken,
            expiresAt = authoritativeSession.expiresAt
        )
    } else {
        currentSession
    }

    val serialized = tracker.serializer.serialize(mergedSession)
    val updated = refreshStorage.updateRefreshSnapshot(transportId, observedSnapshot.generation, serialized)
    if (updated) {
        refreshStorage.readRefreshSnapshot(transportId)?.let { nextSnapshot ->
            attributes.put(KbffObservedRefreshSnapshotKey, nextSnapshot)
        }
        application.attributes.getOrNull(KbffRefreshCoordinatorKey)?.updateCachedSession(transportId, mergedSession)
        suppressKtorProviderBeforeSend(provider.name)
    }
}

private fun ApplicationCall.suppressKtorProviderBeforeSend(providerName: String) {
    val sessionKey = attributes.allKeys.firstOrNull { it.name == "SessionKey" } ?: return
    @Suppress("UNCHECKED_CAST")
    val sessionData = attributes.getOrNull(sessionKey as AttributeKey<Any>) ?: return
    try {
        val method = sessionData.javaClass.getMethod("getProviderData")
        @Suppress("UNCHECKED_CAST")
        val map = method.invoke(sessionData) as? MutableMap<String, Any?> ?: return
        val removed = map.remove(providerName)
        if (removed is kotlinx.coroutines.Deferred<*> && !removed.isCompleted) {
            removed.cancel()
        }
    } catch (_: Exception) {
        // Ignore if session container does not expose providerData
    }
}

/**
 * Conditionally updates the active [KbffSession] using [KbffRefreshSessionStorage] when configured,
 * falling back to `sessions.set` for standard session stores.
 */
suspend fun ApplicationCall.updateKbffSession(transform: (KbffSession) -> KbffSession): Boolean {
    val tracker = resolveKbffSessionTracker()
    val refreshStorage = tracker?.storage as? KbffRefreshSessionStorage
    val transportId = resolveKbffTransportSessionId()
    if (refreshStorage != null && transportId != null) {
        val snapshot = attributes.getOrNull(KbffObservedRefreshSnapshotKey)
            ?: attributes.getOrNull(KbffInitialRefreshSnapshotKey)
            ?: refreshStorage.readRefreshSnapshot(transportId)
            ?: return false
        val current = runCatching { tracker.serializer.deserialize(snapshot.value) }.getOrNull() ?: return false
        val updated = transform(current)
        val serialized = tracker.serializer.serialize(updated)
        if (!refreshStorage.updateRefreshSnapshot(transportId, snapshot.generation, serialized)) {
            return false
        }
        refreshStorage.readRefreshSnapshot(transportId)?.let { nextSnapshot ->
            attributes.put(KbffObservedRefreshSnapshotKey, nextSnapshot)
        }
        application.attributes.getOrNull(KbffRefreshCoordinatorKey)?.updateCachedSession(transportId, updated)
        return true
    }
    val existing = sessions.get<KbffSession>() ?: return false
    sessions.set(transform(existing))
    return true
}

internal suspend fun ApplicationCall.resolveSessionForCsrfValidation(): KbffSession? {
    val tracker = resolveKbffSessionTracker()
    val refreshStorage = tracker?.storage as? KbffRefreshSessionStorage
    if (refreshStorage != null) {
        val transportId = resolveKbffTransportSessionId() ?: return null
        val snapshotValue = attributes.getOrNull(KbffObservedRefreshSnapshotKey)?.value
            ?: attributes.getOrNull(KbffInitialRefreshSnapshotKey)?.value
            ?: refreshStorage.readRefreshSnapshot(transportId)?.value
            ?: refreshStorage.readClaimedSessionSnapshot(transportId)?.value
            ?: return null
        return runCatching {
            tracker.serializer.deserialize(snapshotValue).copy(refreshToken = null)
        }.getOrNull()
    }
    return try {
        sessions.get<KbffSession>()
    } catch (_: IllegalStateException) {
        null
    }
}

internal suspend fun ApplicationCall.clearKbffSessionIfNotClaimed() {
    val tracker = resolveKbffSessionTracker()
    val refreshStorage = tracker?.storage as? KbffRefreshSessionStorage
    val transportId = resolveKbffTransportSessionId()
    if (refreshStorage != null && transportId != null) {
        if (refreshStorage.readClaimedSessionSnapshot(transportId) != null) {
            return
        }
    }
    attributes.put(KbffExplicitClearKey, true)
    sessions.clear<KbffSession>()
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