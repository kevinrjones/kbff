package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.*
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSessionStorage
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSnapshot
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import com.knowledgespike.feature.kbff.domain.service.OidcService
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.sessions.*
import io.ktor.util.AttributeKey
import io.ktor.util.pipeline.PipelinePhase
import io.ktor.utils.io.InternalAPI
import java.net.URI
import java.security.SecureRandom
import java.util.Base64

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
    if (!rawPath.startsWith("/") || rawPath.contains("//")) {
        return false
    }
    val lowerRaw = rawPath.lowercase()
    if (lowerRaw.contains("%2f") || lowerRaw.contains("%5c") || rawPath.contains('\\')) {
        return false
    }
    if (!decodedPath.startsWith("/") || decodedPath.contains("//") || decodedPath.startsWith("/\\")) {
        return false
    }
    if (decodedPath.contains('\\') || decodedPath.any { it.isISOControl() }) {
        return false
    }
    if (hasDotSegment(rawPath) || hasDotSegment(decodedPath)) {
        return false
    }
    return true
}

private fun hasDotSegment(path: String): Boolean =
    path.split('/').any { rawSegment ->
        val clean = rawSegment.substringBefore(';')
        rawSegment == "." || rawSegment == ".." || clean == "." || clean == ".."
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
private val KbffDirectlyPersistedKey = AttributeKey<Boolean>("KbffDirectlyPersisted")
private val KbffStartedWhileClaimedKey = AttributeKey<Boolean>("KbffStartedWhileClaimed")
private val KbffRefreshBridgeInstalledKey = AttributeKey<Boolean>("KbffRefreshSessionBridgeInstalled")
private val KTOR_SHARED_SESSION_ID_KEY = AttributeKey<String>("SessionId")
private val TRANSPORT_SECURE_RANDOM = SecureRandom()
internal val KbffSessionCapturePhase = PipelinePhase("KbffSessionCapture")
private val KbffSessionWriteBridgePhase = PipelinePhase("KbffSessionWriteBridge")

internal fun generateKbffTransportId(): String {
    val bytes = ByteArray(32)
    TRANSPORT_SECURE_RANDOM.nextBytes(bytes)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}

internal suspend fun ApplicationCall.persistKbffSessionDirectly(transportId: String, session: KbffSession) {
    val provider = resolveKbffSessionProvider()
        ?: throw IllegalStateException("KbffSession provider is not registered")
    val tracker = resolveKbffSessionTracker()
        ?: throw IllegalStateException("Server-side SessionTrackerById storage is required for KbffSession")
    tracker.validate(session)
    val serialized = tracker.serializer.serialize(session)
    tracker.storage.write(transportId, serialized)
    provider.transport.send(this, transportId)
    attributes.put(KbffDirectlyPersistedKey, true)
    sessions.set(session)
}

@OptIn(InternalAPI::class)
internal fun validateKbffSessionConfiguration(
    application: Application,
    configuration: KbffConfiguration,
    sessionStorage: KbffSessionStorage? = null,
    requireExplicitSessionStorage: Boolean = false
) {
    val provider = application.attributes.getOrNull(SessionProvidersKey)
        ?.singleOrNull { it.type == KbffSession::class }

    if (sessionStorage != null) {
        if (provider == null) {
            throw IllegalStateException("Ktor Sessions plugin must register cookie<KbffSession>(..., sessionStorage) before kbffAuthRoutes")
        }
        val tracker = provider.tracker as? SessionTrackerById<*>
            ?: throw IllegalStateException("Server-side SessionTrackerById storage is required for KbffSession")
        if (tracker.storage !== sessionStorage) {
            throw IllegalStateException("kbffAuthRoutes sessionStorage must be the exact same instance registered in Ktor Sessions")
        }
    }

    if (!configuration.isProduction) return

    if ((requireExplicitSessionStorage && sessionStorage == null) || provider == null) {
        throw IllegalStateException("Production mode requires server-side KbffSession storage registered in Ktor Sessions")
    }
    if (provider.tracker !is SessionTrackerById<*>) {
        throw IllegalStateException("Production mode requires server-side SessionTrackerById for KbffSession")
    }
    val cookieTransport = provider.transport as? SessionTransportCookie
        ?: throw IllegalStateException("Production mode requires cookie-based SessionTransportCookie for KbffSession")
    if (!cookieTransport.name.startsWith("__Host-")) {
        throw IllegalStateException("Production KbffSession cookie name must use the '__Host-' prefix")
    }
    val cookie = cookieTransport.configuration
    if (!cookie.httpOnly) {
        throw IllegalStateException("Production KbffSession cookie must set httpOnly = true")
    }
    if (!cookie.secure) {
        throw IllegalStateException("Production KbffSession cookie must set secure = true")
    }
    if (cookie.path != "/") {
        throw IllegalStateException("Production KbffSession cookie must set path = \"/\"")
    }
    if (cookie.domain != null) {
        throw IllegalStateException("Production KbffSession cookie must not set domain")
    }
    val sameSite = cookie.extensions.entries
        .firstOrNull { (k, _) -> k.equals("SameSite", ignoreCase = true) }
        ?.value
    if (sameSite == null || (!sameSite.equals("Lax", ignoreCase = true) && !sameSite.equals("Strict", ignoreCase = true))) {
        throw IllegalStateException("Production KbffSession cookie must set SameSite=Lax or SameSite=Strict")
    }
    val maxAllowedCookieAgeSeconds = KbffSession.ABSOLUTE_TIMEOUT_MILLIS / 1_000L
    val configuredMaxAge = cookie.maxAgeInSeconds
    if (configuredMaxAge != null && (configuredMaxAge < 0L || configuredMaxAge > maxAllowedCookieAgeSeconds)) {
        throw IllegalStateException(
            "Production KbffSession cookie maxAgeInSeconds must be null/0 (session-scoped) or <= $maxAllowedCookieAgeSeconds seconds"
        )
    }
}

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

@OptIn(InternalAPI::class)
private suspend fun ApplicationCall.flushConditionalKbffSessionWrite() {
    if (attributes.allKeys.none { it.name == "SessionKey" }) return
    val provider = resolveKbffSessionProvider() ?: return
    val tracker = provider.tracker as? SessionTrackerById<KbffSession> ?: return
    val otherByIdProvider = application.attributes.getOrNull(SessionProvidersKey)
        ?.firstOrNull { it.type != KbffSession::class && it.tracker is SessionTrackerById<*> }

    if (attributes.getOrNull(KbffDirectlyPersistedKey) == true) {
        restoreOtherProviderSessionId(otherByIdProvider)
        suppressKtorProviderBeforeSend(provider.name)
        return
    }

    val explicitlyCleared = attributes.getOrNull(KbffExplicitClearKey) == true
    if (explicitlyCleared) {
        restoreOtherProviderSessionId(otherByIdProvider)
        return
    }

    val refreshStorage = tracker.storage as? KbffRefreshSessionStorage
    val transportId = resolveKbffTransportSessionId()
    val startedWhileClaimed = attributes.getOrNull(KbffStartedWhileClaimedKey) == true

    if (refreshStorage != null && transportId != null && refreshStorage.readClaimedSessionSnapshot(transportId) != null) {
        restoreOtherProviderSessionId(otherByIdProvider)
        suppressKtorProviderBeforeSend(provider.name)
        return
    }

    val initialSnapshot = attributes.getOrNull(KbffInitialRefreshSnapshotKey)
    val observedSnapshot = attributes.getOrNull(KbffObservedRefreshSnapshotKey)
        ?: initialSnapshot
        ?: if (startedWhileClaimed && refreshStorage != null && transportId != null) {
            refreshStorage.readRefreshSnapshot(transportId)
        } else {
            null
        }

    val currentSession = try {
        sessions.get<KbffSession>()
    } catch (_: Exception) {
        null
    }

    if (currentSession == null) {
        if (startedWhileClaimed && observedSnapshot != null) {
            suppressKtorProviderBeforeSend(provider.name)
        }
        restoreOtherProviderSessionId(otherByIdProvider)
        return
    }

    if (otherByIdProvider != null) {
        persistIsolatedFromOtherSessionProviders(
            provider = provider,
            tracker = tracker,
            refreshStorage = refreshStorage,
            transportId = transportId,
            currentSession = currentSession,
            initialSnapshot = initialSnapshot,
            observedSnapshot = observedSnapshot,
            otherByIdProvider = otherByIdProvider
        )
        return
    }

    if (refreshStorage == null || transportId == null || observedSnapshot == null || !observedSnapshot.conditionalUpdateRequired) {
        return
    }

    val baselineSession = initialSnapshot?.let {
        runCatching { tracker.serializer.deserialize(it.value) }.getOrNull()
    }
    if (baselineSession != null && currentSession == baselineSession) return

    val mergedSession = mergeConditionalSessionMutation(currentSession, baselineSession, initialSnapshot, observedSnapshot, tracker)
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

private suspend fun ApplicationCall.persistIsolatedFromOtherSessionProviders(
    provider: SessionProvider<KbffSession>,
    tracker: SessionTrackerById<KbffSession>,
    refreshStorage: KbffRefreshSessionStorage?,
    transportId: String?,
    currentSession: KbffSession,
    initialSnapshot: KbffRefreshSnapshot?,
    observedSnapshot: KbffRefreshSnapshot?,
    otherByIdProvider: SessionProvider<*>
) {
    tracker.validate(currentSession)
    if (transportId == null) {
        val freshTransportId = generateKbffTransportId()
        val serialized = tracker.serializer.serialize(currentSession)
        tracker.storage.write(freshTransportId, serialized)
        provider.transport.send(this, freshTransportId)
    } else {
        val baselineSession = initialSnapshot?.let {
            runCatching { tracker.serializer.deserialize(it.value) }.getOrNull()
        }
        if (baselineSession == null || currentSession != baselineSession) {
            val merged = mergeConditionalSessionMutation(currentSession, baselineSession, initialSnapshot, observedSnapshot, tracker)
            val serialized = tracker.serializer.serialize(merged)
            if (refreshStorage != null && observedSnapshot != null && observedSnapshot.conditionalUpdateRequired) {
                if (refreshStorage.updateRefreshSnapshot(transportId, observedSnapshot.generation, serialized)) {
                    refreshStorage.readRefreshSnapshot(transportId)?.let { attributes.put(KbffObservedRefreshSnapshotKey, it) }
                    application.attributes.getOrNull(KbffRefreshCoordinatorKey)?.updateCachedSession(transportId, merged)
                }
            } else {
                tracker.storage.write(transportId, serialized)
            }
            if (!provider.sendOnlyIfModified) {
                provider.transport.send(this, transportId)
            }
        } else if (!provider.sendOnlyIfModified) {
            provider.transport.send(this, transportId)
        }
    }
    restoreOtherProviderSessionId(otherByIdProvider)
    suppressKtorProviderBeforeSend(provider.name)
}

private fun mergeConditionalSessionMutation(
    currentSession: KbffSession,
    baselineSession: KbffSession?,
    initialSnapshot: KbffRefreshSnapshot?,
    observedSnapshot: KbffRefreshSnapshot?,
    tracker: SessionTrackerById<KbffSession>
): KbffSession {
    val authoritativeSession = observedSnapshot?.let {
        runCatching { tracker.serializer.deserialize(it.value) }.getOrNull()
    }
    return if (
        observedSnapshot != null &&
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
}

private fun ApplicationCall.restoreOtherProviderSessionId(otherByIdProvider: SessionProvider<*>?) {
    if (otherByIdProvider == null) return
    val otherId = runCatching { otherByIdProvider.transport.receive(this) }
        .getOrNull()
        ?.takeIf { it.isNotBlank() }
    if (otherId != null) {
        attributes.put(KTOR_SHARED_SESSION_ID_KEY, otherId)
    } else {
        attributes.remove(KTOR_SHARED_SESSION_ID_KEY)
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