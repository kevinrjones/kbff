package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.ProxyEndpoint
import com.knowledgespike.feature.kbff.domain.model.hasValidSessionId
import com.knowledgespike.feature.kbff.domain.model.isExpired
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSessionStorage
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.domain.util.UriUtils
import com.knowledgespike.feature.kbff.presentation.auth.verifyCsrfTokenSuspend
import io.ktor.client.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.util.*
import io.ktor.utils.io.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import org.slf4j.LoggerFactory
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.util.Locale

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.route.KbffProxyRoutes")

internal val KbffRefreshCoordinatorKey = AttributeKey<SessionRefreshCoordinator>("KbffRefreshCoordinator")

internal data class SessionIsolationKey(
    val transportId: String,
    val sessionId: String,
    val principalKey: String = "session:$transportId|$sessionId"
) {
    init {
        require(transportId.isNotBlank()) { "transportId must not be blank" }
        require(sessionId.isNotBlank()) { "sessionId must not be blank" }
    }
}

internal class KeyedConcurrencyLimiter<K : Any>(private val maxPerKey: Int) {
    private val inFlight = HashMap<K, Int>()

    fun tryAcquire(key: K): Boolean = synchronized(inFlight) {
        val count = inFlight[key] ?: 0
        if (count >= maxPerKey) return@synchronized false
        inFlight[key] = count + 1
        true
    }

    fun release(key: K) = synchronized(inFlight) {
        val count = inFlight[key] ?: return@synchronized
        if (count <= 1) inFlight.remove(key) else inFlight[key] = count - 1
    }
}

internal typealias PerSessionConcurrencyLimiter = KeyedConcurrencyLimiter<SessionIsolationKey>
internal typealias PerPrincipalConcurrencyLimiter = KeyedConcurrencyLimiter<String>

internal class SessionRefreshCoordinator(
    private val clockMillis: () -> Long = System::currentTimeMillis
) {
    private class Entry(
        val mutex: Mutex = Mutex(),
        var waiters: Int = 0,
        var invalidationEpoch: Long = 0L,
        var refreshedSession: KbffSession? = null,
        var cacheExpiresAt: Long = 0L,
        var refreshFailedUntil: Long = 0L
    )

    private val entries = HashMap<String, Entry>()

    fun invalidate(transportId: String) {
        if (transportId.isBlank()) return
        synchronized(entries) {
            val now = clockMillis()
            pruneExpiredLocked(now)
            if (transportId !in entries) {
                evictOneIdleIfAtCapacityLocked()
            }
            val entry = entries.getOrPut(transportId) { Entry() }
            entry.invalidationEpoch += 1L
            entry.refreshedSession = null
            entry.cacheExpiresAt = 0L
            entry.refreshFailedUntil = now + FAILED_REFRESH_CACHE_MILLIS
        }
    }

    internal fun peekCachedSession(transportId: String): KbffSession? = synchronized(entries) {
        val now = clockMillis()
        val entry = entries[transportId] ?: return@synchronized null
        if (entry.refreshFailedUntil > now || entry.cacheExpiresAt <= now) return@synchronized null
        entry.refreshedSession
    }

    internal fun updateCachedSession(transportId: String, session: KbffSession) {
        if (transportId.isBlank() || !session.hasValidSessionId()) return
        synchronized(entries) {
            val now = clockMillis()
            val entry = entries[transportId] ?: return@synchronized
            if (entry.refreshFailedUntil > now || entry.cacheExpiresAt <= now) return@synchronized
            if (entry.refreshedSession?.sessionId == session.sessionId) {
                entry.refreshedSession = session
            }
        }
    }

    internal sealed interface RefreshOutcome {
        data class Refreshed(val session: KbffSession) : RefreshOutcome
        data object Failed : RefreshOutcome
        data object ClaimedElsewhere : RefreshOutcome
    }

    suspend fun withRefreshLock(
        transportId: String,
        block: suspend (cachedRefreshed: KbffSession?) -> KbffSession?
    ): KbffSession? = withRefreshLock(transportId, expectedSessionId = null) { cached, _ ->
        block(cached)
    }

    suspend fun withRefreshLock(
        transportId: String,
        expectedSessionId: String?,
        block: suspend (cachedRefreshed: KbffSession?, isInvalidated: () -> Boolean) -> KbffSession?
    ): KbffSession? {
        return when (
            val outcome = withRefreshOutcomeLock(transportId, expectedSessionId) { cached, isInvalidated ->
                val session = block(cached, isInvalidated)
                if (session != null) RefreshOutcome.Refreshed(session) else RefreshOutcome.Failed
            }
        ) {
            is RefreshOutcome.Refreshed -> outcome.session
            RefreshOutcome.Failed, RefreshOutcome.ClaimedElsewhere -> null
        }
    }

    internal suspend fun withRefreshOutcomeLock(
        transportId: String,
        expectedSessionId: String?,
        block: suspend (cachedRefreshed: KbffSession?, isInvalidated: () -> Boolean) -> RefreshOutcome
    ): RefreshOutcome {
        require(transportId.isNotBlank()) { "transportId must not be blank" }
        require(expectedSessionId == null || expectedSessionId.isNotBlank()) { "expectedSessionId must not be blank" }
        val entry = synchronized(entries) {
            val now = clockMillis()
            pruneExpiredLocked(now)
            if (transportId !in entries) {
                evictOneIdleIfAtCapacityLocked()
            }
            entries.getOrPut(transportId) { Entry() }.also { it.waiters += 1 }
        }
        return try {
            entry.mutex.withLock {
                val (startEpoch, cached) = synchronized(entries) {
                    val now = clockMillis()
                    if (entry.refreshFailedUntil > now) return@withLock RefreshOutcome.Failed
                    val validCached = entry.refreshedSession?.takeIf {
                        entry.cacheExpiresAt > now && (expectedSessionId == null || it.sessionId == expectedSessionId)
                    }
                    entry.invalidationEpoch to validCached
                }
                val isInvalidated = {
                    synchronized(entries) { entry.invalidationEpoch != startEpoch }
                }
                val outcome = block(cached, isInvalidated)
                synchronized(entries) {
                    val now = clockMillis()
                    if (entry.invalidationEpoch != startEpoch) {
                        entry.refreshedSession = null
                        entry.cacheExpiresAt = 0L
                        entry.refreshFailedUntil = maxOf(entry.refreshFailedUntil, now + FAILED_REFRESH_CACHE_MILLIS)
                        RefreshOutcome.Failed
                    } else {
                        when (outcome) {
                            is RefreshOutcome.Refreshed -> {
                                if (outcome.session.hasValidSessionId()) {
                                    entry.refreshedSession = outcome.session
                                    entry.cacheExpiresAt = now + REFRESH_RESULT_CACHE_MILLIS
                                    entry.refreshFailedUntil = 0L
                                    outcome
                                } else {
                                    entry.refreshedSession = null
                                    entry.cacheExpiresAt = now + FAILED_REFRESH_CACHE_MILLIS
                                    entry.refreshFailedUntil = entry.cacheExpiresAt
                                    RefreshOutcome.Failed
                                }
                            }
                            RefreshOutcome.ClaimedElsewhere -> {
                                entry.refreshedSession = null
                                entry.cacheExpiresAt = 0L
                                entry.refreshFailedUntil = 0L
                                RefreshOutcome.ClaimedElsewhere
                            }
                            RefreshOutcome.Failed -> {
                                entry.refreshedSession = null
                                entry.cacheExpiresAt = now + FAILED_REFRESH_CACHE_MILLIS
                                entry.refreshFailedUntil = entry.cacheExpiresAt
                                RefreshOutcome.Failed
                            }
                        }
                    }
                }
            }
        } finally {
            synchronized(entries) {
                entry.waiters -= 1
                val now = clockMillis()
                if (
                    entry.waiters == 0 &&
                    entry.cacheExpiresAt <= now &&
                    entry.refreshFailedUntil <= now &&
                    entries[transportId] === entry
                ) {
                    entries.remove(transportId)
                }
            }
        }
    }

    private fun pruneExpiredLocked(now: Long) {
        entries.entries.removeIf { (_, value) ->
            value.waiters == 0 && value.cacheExpiresAt <= now && value.refreshFailedUntil <= now
        }
    }

    private fun evictOneIdleIfAtCapacityLocked() {
        if (entries.size < MAX_CACHED_REFRESHES) return
        entries.entries
            .filter { (_, value) -> value.waiters == 0 }
            .minByOrNull { (_, value) -> maxOf(value.cacheExpiresAt, value.refreshFailedUntil) }
            ?.key
            ?.let(entries::remove)
    }

    private companion object {
        const val MAX_CACHED_REFRESHES = 10_000
        const val REFRESH_RESULT_CACHE_MILLIS = 30_000L
        const val FAILED_REFRESH_CACHE_MILLIS = 1_000L
    }
}

private class ProxyRuntime(
    val configuration: KbffConfiguration,
    val proxyHttpClient: HttpClient,
    val oidcService: OidcService,
    val concurrencyLimiter: Semaphore,
    val perSessionLimiter: PerSessionConcurrencyLimiter,
    val perPrincipalLimiter: PerPrincipalConcurrencyLimiter,
    val refreshCoordinator: SessionRefreshCoordinator
)

/**
 * Mounts authenticated reverse-proxy endpoints defined in [configuration].
 *
 * When `oidc.sslCertificatePath` is configured for a private identity-provider CA, supply a
 * separate [httpClient] engine here rather than sharing the custom-CA OIDC `HttpClient` engine
 * passed to [oidcService], so private OIDC trust anchors are not trusted for upstream API calls.
 */
fun Route.kbffProxyRoutes(
    configuration: KbffConfiguration,
    httpClient: HttpClient,
    oidcService: OidcService,
) {
    val config = configuration.snapshot().apply { validate() }
    if (!config.oidc.sslCertificatePath.isNullOrBlank() && httpClient.engine === oidcService.clientEngine) {
        logger.warn(
            "kbffProxyRoutes shares an HttpClient engine with OidcService while oidc.sslCertificatePath is set; " +
                "supply separate HttpClient instances to isolate OIDC custom CA trust from upstream proxy TLS."
        )
    }
    validateKbffSessionConfiguration(application, config)
    application.installKbffRefreshSessionBridge()
    application.attributes.put(KbffOidcServiceKey, oidcService)
    val proxyHttpClient = HttpClient(httpClient.engine) {
        followRedirects = false
    }
    application.monitor.subscribe(ApplicationStopped) {
        proxyHttpClient.close()
    }
    val runtime = ProxyRuntime(
        configuration = config,
        proxyHttpClient = proxyHttpClient,
        oidcService = oidcService,
        concurrencyLimiter = Semaphore(config.proxy.maxConcurrentRequests),
        perSessionLimiter = PerSessionConcurrencyLimiter(config.proxy.maxConcurrentRequestsPerSession),
        perPrincipalLimiter = PerPrincipalConcurrencyLimiter(config.proxy.maxConcurrentRequestsPerPrincipal),
        refreshCoordinator = application.attributes.computeIfAbsent(KbffRefreshCoordinatorKey) {
            SessionRefreshCoordinator()
        }
    )

    config.proxy.endpoints.forEach { endpoint ->
        val path = endpoint.path.removePrefix("/")
        route("/$path/{proxy...}") {
            handle {
                call.handleProxyRequest(endpoint, runtime)
            }
        }
    }
}

private suspend fun RoutingCall.handleProxyRequest(
    endpoint: ProxyEndpoint,
    runtime: ProxyRuntime
) {
    logger.debug("Handling proxy request for endpoint {}", endpoint.path)
    disableCaching()
    val rawMethod = request.httpMethod.value
    if (rawMethod != rawMethod.uppercase(Locale.ROOT) || !isProxyMethodAllowed(rawMethod, endpoint)) {
        respond(HttpStatusCode.MethodNotAllowed, "HTTP method is not enabled for this proxy endpoint")
        return
    }
    val canonicalMethod = HttpMethod.parse(rawMethod)
    if (
        runtime.configuration.security.enableProxyFetchMetadataProtection &&
        hasDisallowedProxyFetchMetadata()
    ) {
        logger.warn("Proxy request for endpoint {} rejected by Fetch Metadata", endpoint.path)
        respond(HttpStatusCode.Forbidden, "Cross-site proxy requests are not allowed")
        return
    }
    if (!verifyCsrfTokenSuspend(runtime.configuration.security)) {
        logger.warn("Proxy request for endpoint {} rejected due to invalid CSRF", endpoint.path)
        respondCsrfRejected()
        return
    }

    val isolationKey = resolveProxySessionIdentity()
    if (isolationKey == null) {
        clearKbffSessionIfNotClaimed()
        respondUnauthorized()
        return
    }
    val targetUrl = resolveProxyTarget(this, runtime.configuration, endpoint) ?: return
    executeProxyWithLimits(this, endpoint, canonicalMethod, targetUrl, isolationKey, runtime)
}

private fun RoutingCall.hasDisallowedProxyFetchMetadata(): Boolean {
    val sites = request.headers.getAll("Sec-Fetch-Site").orEmpty()
    val modes = request.headers.getAll("Sec-Fetch-Mode").orEmpty()
    return sites.any { it.equals("cross-site", ignoreCase = true) } ||
        modes.any { it.equals("navigate", ignoreCase = true) }
}

private fun isProxyMethodAllowed(method: String, endpoint: ProxyEndpoint): Boolean {
    val normalizedMethod = method.uppercase(Locale.ROOT)
    if (method != normalizedMethod) return false
    return normalizedMethod in endpoint.allowedMethods &&
        (normalizedMethod !in SAFE_PROXY_METHODS || normalizedMethod in endpoint.safeMethods)
}

private suspend fun resolveProxyTarget(
    call: RoutingCall,
    configuration: KbffConfiguration,
    endpoint: ProxyEndpoint
): Url? {
    val targetUrl = buildTargetUrl(endpoint.targetUrl, call)
    if (targetUrl == null) {
        call.respond(HttpStatusCode.BadRequest, "Invalid proxy path or query")
        return null
    }

    if (!UriUtils.isTrustedInternalTarget(targetUrl.toString(), listOf(endpoint.targetUrl))) {
        logger.error("Blocking an untrusted target for proxy endpoint {}", endpoint.path)
        call.respond(HttpStatusCode.Forbidden, "Untrusted proxy target")
        return null
    }
    return targetUrl
}

private suspend fun ApplicationCall.resolveProxySessionIdentity(): SessionIsolationKey? {
    val transportId = resolveKbffTransportSessionId() ?: return null
    val tracker = resolveKbffSessionTracker() ?: return null
    val refreshStorage = tracker.storage as? KbffRefreshSessionStorage
    val now = System.currentTimeMillis()
    val candidate = if (refreshStorage != null) {
        val raw = attributes.getOrNull(KbffObservedRefreshSnapshotKey)?.value
            ?: attributes.getOrNull(KbffInitialRefreshSnapshotKey)?.value
            ?: refreshStorage.readRefreshSnapshot(transportId)?.value
            ?: refreshStorage.readClaimedSessionSnapshot(transportId)?.value
            ?: return null
        runCatching { tracker.serializer.deserialize(raw) }.getOrNull()
    } else {
        sessions.get<KbffSession>()
    }
    if (
        candidate == null ||
        !candidate.hasValidSessionId() ||
        candidate.isExpired(now) ||
        candidate.accessToken.isNullOrBlank()
    ) {
        return null
    }
    val isolationKey = SessionIsolationKey(transportId = transportId, sessionId = candidate.sessionId)
    return isolationKey.copy(principalKey = resolvePrincipalKey(candidate, isolationKey))
}

private suspend fun executeProxyWithLimits(
    call: ApplicationCall,
    endpoint: ProxyEndpoint,
    canonicalMethod: HttpMethod,
    targetUrl: Url,
    isolationKey: SessionIsolationKey,
    runtime: ProxyRuntime
) {
    if (!runtime.perSessionLimiter.tryAcquire(isolationKey)) {
        call.respond(HttpStatusCode.TooManyRequests, "Too many concurrent requests for this session")
        return
    }

    var responseStarted = false
    var globalPermitAcquired = false
    var acquiredPrincipalKey: String? = null
    try {
        val principalKey = isolationKey.principalKey
        if (!runtime.perPrincipalLimiter.tryAcquire(principalKey)) {
            call.respond(HttpStatusCode.TooManyRequests, "Too many concurrent requests for this user")
            return
        }
        acquiredPrincipalKey = principalKey
        if (!runtime.concurrencyLimiter.tryAcquire()) {
            call.respond(HttpStatusCode.ServiceUnavailable, "Proxy capacity is full")
            return
        }
        globalPermitAcquired = true
        withTimeout(runtime.configuration.proxy.requestTimeoutMillis) {
            val currentSession = resolveActiveProxySession(call, isolationKey, runtime) ?: return@withTimeout
            if (resolvePrincipalKey(currentSession, isolationKey) != principalKey) {
                logger.warn("Proxy session identity changed while resolving session {}", isolationKey.sessionId)
                call.clearKbffSessionIfNotClaimed()
                call.respondUnauthorized()
                return@withTimeout
            }
            executeProxyRequest(
                proxyHttpClient = runtime.proxyHttpClient,
                endpoint = endpoint,
                canonicalMethod = canonicalMethod,
                targetUrl = targetUrl,
                call = call,
                session = currentSession,
                maxRequestBytes = runtime.configuration.proxy.maxRequestBytes,
                maxResponseBytes = runtime.configuration.proxy.maxResponseBytes
            ) { responseStarted = true }
        }
    } catch (exception: Exception) {
        handleProxyExecutionFailure(call, endpoint, exception, responseStarted)
    } finally {
        if (globalPermitAcquired) runtime.concurrencyLimiter.release()
        acquiredPrincipalKey?.let(runtime.perPrincipalLimiter::release)
        runtime.perSessionLimiter.release(isolationKey)
    }
}

private suspend fun resolveActiveProxySession(
    call: ApplicationCall,
    isolationKey: SessionIsolationKey,
    runtime: ProxyRuntime
): KbffSession? {
    val tracker = call.resolveKbffSessionTracker()
    val refreshStorage = tracker?.storage as? KbffRefreshSessionStorage
    val resolution = call.resolveCoordinatedKbffSession(
        oidcService = runtime.oidcService,
        refreshCoordinator = runtime.refreshCoordinator,
        refreshWindowMillis = 10_000
    )
    return when (resolution) {
        is KbffSessionResolution.Active -> {
            if (refreshStorage == null && !isStandardSessionStorageActive(tracker, isolationKey.transportId)) {
                runtime.refreshCoordinator.invalidate(isolationKey.transportId)
                call.clearKbffSessionIfNotClaimed()
                call.respondUnauthorized()
                null
            } else {
                resolution.session
            }
        }
        KbffSessionResolution.RefreshClaimedElsewhere -> {
            call.response.headers.append(HttpHeaders.RetryAfter, "1")
            call.respond(HttpStatusCode.ServiceUnavailable, "Session refresh in progress")
            null
        }
        KbffSessionResolution.Unauthorized, KbffSessionResolution.RefreshableChallengeOnly -> {
            call.clearKbffSessionIfNotClaimed()
            call.respondUnauthorized()
            null
        }
    }
}

private suspend fun handleProxyExecutionFailure(
    call: ApplicationCall,
    endpoint: ProxyEndpoint,
    exception: Exception,
    responseStarted: Boolean
) {
    when (exception) {
        is TimeoutCancellationException -> {
            logger.warn("Proxy request for endpoint {} exceeded its timeout", endpoint.path)
            if (!responseStarted) call.respond(HttpStatusCode.GatewayTimeout, "Proxy request timed out")
        }
        is ResponseSizeLimitExceededException -> {
            logger.warn("Proxy response for endpoint {} exceeded its size limit", endpoint.path)
        }
        is RequestSizeLimitExceededException -> {
            if (!responseStarted) call.respond(HttpStatusCode.PayloadTooLarge, "Request body exceeds the configured size limit")
        }
        is CancellationException -> throw exception
        else -> {
            logger.error("Proxy request failed for endpoint {} with error {}", endpoint.path, exception::class.simpleName)
            if (!responseStarted) call.respond(HttpStatusCode.BadGateway, "Downstream API unavailable")
        }
    }
}

private fun resolvePrincipalKey(session: KbffSession, fallbackIsolationKey: SessionIsolationKey): String {
    val sub = session.claims.firstOrNull { it.type == "sub" }?.value?.takeIf { it.isNotBlank() }
    val iss = session.claims.firstOrNull { it.type == "iss" }?.value?.takeIf { it.isNotBlank() }
    return when {
        sub != null && iss != null -> "sub:$iss|$sub"
        sub != null -> "sub:$sub"
        else -> "session:${fallbackIsolationKey.transportId}|${fallbackIsolationKey.sessionId}"
    }
}

private suspend fun isStandardSessionStorageActive(
    tracker: SessionTrackerById<KbffSession>?,
    transportId: String
): Boolean {
    if (tracker == null || transportId.isBlank()) return false
    return when (val storage = tracker.storage) {
        is KbffSessionStorage -> storage.readSession(transportId).isRight()
        else -> try {
            storage.read(transportId)
            true
        } catch (_: NoSuchElementException) {
            false
        }
    }
}

internal sealed interface KbffSessionResolution {
    data class Active(val session: KbffSession, val transportId: String) : KbffSessionResolution
    data object Unauthorized : KbffSessionResolution
    data object RefreshableChallengeOnly : KbffSessionResolution
    data object RefreshClaimedElsewhere : KbffSessionResolution
}

internal suspend fun ApplicationCall.resolveCoordinatedKbffSession(
    oidcService: OidcService?,
    refreshCoordinator: SessionRefreshCoordinator = application.attributes.computeIfAbsent(KbffRefreshCoordinatorKey) {
        SessionRefreshCoordinator()
    },
    refreshWindowMillis: Int = 0
): KbffSessionResolution {
    val transportId = resolveKbffTransportSessionId() ?: return KbffSessionResolution.Unauthorized
    val tracker = resolveKbffSessionTracker() ?: return KbffSessionResolution.Unauthorized
    val refreshStorage = tracker.storage as? KbffRefreshSessionStorage
    val now = System.currentTimeMillis()

    if (refreshStorage != null) {
        val snapshot = refreshStorage.readRefreshSnapshot(transportId)
        val expectedSessionId = if (snapshot != null) {
            val stored = runCatching { tracker.serializer.deserialize(snapshot.value) }.getOrNull()
            if (
                stored == null ||
                !stored.hasValidSessionId() ||
                stored.isExpired(now) ||
                stored.accessToken.isNullOrBlank()
            ) {
                return KbffSessionResolution.Unauthorized
            }
            val expiresAt = stored.expiresAt
            val mustRefresh = expiresAt == null || expiresAt <= now + refreshWindowMillis
            if (!mustRefresh) {
                attributes.put(KbffObservedRefreshSnapshotKey, snapshot)
                return KbffSessionResolution.Active(stored, transportId)
            }
            if (stored.refreshToken.isNullOrBlank()) {
                return KbffSessionResolution.Unauthorized
            }
            if (oidcService == null) {
                return KbffSessionResolution.RefreshableChallengeOnly
            }
            stored.sessionId
        } else {
            val claimed = refreshStorage.readClaimedSessionSnapshot(transportId)
            if (claimed == null) {
                val raced = refreshStorage.readRefreshSnapshot(transportId)
                    ?: return KbffSessionResolution.Unauthorized
                val racedSession = runCatching { tracker.serializer.deserialize(raced.value) }.getOrNull()
                    ?: return KbffSessionResolution.Unauthorized
                if (!racedSession.hasValidSessionId() || racedSession.isExpired(now) || racedSession.accessToken.isNullOrBlank()) {
                    return KbffSessionResolution.Unauthorized
                }
                val racedExpiresAt = racedSession.expiresAt
                if (racedExpiresAt != null && racedExpiresAt > now + refreshWindowMillis) {
                    attributes.put(KbffObservedRefreshSnapshotKey, raced)
                    return KbffSessionResolution.Active(racedSession, transportId)
                }
                if (racedSession.refreshToken.isNullOrBlank()) return KbffSessionResolution.Unauthorized
                if (oidcService == null) return KbffSessionResolution.RefreshableChallengeOnly
                racedSession.sessionId
            } else {
                val claimedSession = runCatching { tracker.serializer.deserialize(claimed.value) }.getOrNull()
                    ?: return KbffSessionResolution.Unauthorized
                if (!claimedSession.hasValidSessionId() || claimedSession.isExpired(now)) {
                    return KbffSessionResolution.Unauthorized
                }
                claimedSession.sessionId
            }
        }

        val outcome = refreshCoordinator.withRefreshOutcomeLock(transportId, expectedSessionId) { _, _ ->
            refreshWithAuthoritativeStorageOutcome(
                transportId = transportId,
                tracker = tracker,
                refreshStorage = refreshStorage,
                oidcService = oidcService,
                window = refreshWindowMillis
            )
        }
        return when (outcome) {
            is SessionRefreshCoordinator.RefreshOutcome.Refreshed -> {
                refreshStorage.readRefreshSnapshot(transportId)?.let { attributes.put(KbffObservedRefreshSnapshotKey, it) }
                KbffSessionResolution.Active(outcome.session, transportId)
            }
            SessionRefreshCoordinator.RefreshOutcome.ClaimedElsewhere -> KbffSessionResolution.RefreshClaimedElsewhere
            SessionRefreshCoordinator.RefreshOutcome.Failed -> KbffSessionResolution.Unauthorized
        }
    }

    val session = sessions.get<KbffSession>() ?: return KbffSessionResolution.Unauthorized
    if (!session.hasValidSessionId() || session.isExpired(now) || session.accessToken.isNullOrBlank()) {
        return KbffSessionResolution.Unauthorized
    }
    val expiresAt = session.expiresAt
    val mustRefresh = expiresAt == null || expiresAt <= now + refreshWindowMillis
    if (!mustRefresh) {
        return KbffSessionResolution.Active(session, transportId)
    }
    if (session.refreshToken.isNullOrBlank()) {
        return KbffSessionResolution.Unauthorized
    }
    if (oidcService == null) {
        return KbffSessionResolution.RefreshableChallengeOnly
    }

    val refreshed = refreshCoordinator.withRefreshLock(transportId, session.sessionId) { cachedRefreshed, isInvalidated ->
        val lockNow = System.currentTimeMillis()
        if (isInvalidated() || !isStandardSessionStorageActive(tracker, transportId)) {
            return@withRefreshLock null
        }
        if (
            cachedRefreshed != null &&
            cachedRefreshed.hasValidSessionId() &&
            !cachedRefreshed.isExpired(lockNow) &&
            !cachedRefreshed.accessToken.isNullOrBlank() &&
            cachedRefreshed.expiresAt != null &&
            cachedRefreshed.expiresAt > lockNow + refreshWindowMillis
        ) {
            return@withRefreshLock cachedRefreshed
        }

        val currentStored = cachedRefreshed?.takeUnless { it.isExpired(lockNow) }
            ?: sessions.get<KbffSession>()?.takeUnless { it.isExpired(lockNow) }
            ?: session.takeUnless { it.isExpired(lockNow) }
            ?: return@withRefreshLock null
        val currentExpiresAt = currentStored.expiresAt
        if (
            !currentStored.accessToken.isNullOrBlank() &&
            currentExpiresAt != null &&
            currentExpiresAt > lockNow + refreshWindowMillis
        ) {
            return@withRefreshLock currentStored
        }

        val refreshToken = currentStored.refreshToken
        if (refreshToken.isNullOrBlank()) {
            logger.warn("Access token expired and no refresh token is available")
            return@withRefreshLock null
        }

        logger.info("Access token expired or about to expire, attempting refresh")
        val refreshedSession = performOidcRefresh(oidcService, refreshToken, currentStored)
        val finishNow = System.currentTimeMillis()
        if (isInvalidated() || !isStandardSessionStorageActive(tracker, transportId)) {
            return@withRefreshLock null
        }
        if (
            refreshedSession == null ||
            !refreshedSession.hasValidSessionId() ||
            refreshedSession.isExpired(finishNow) ||
            refreshedSession.accessToken.isNullOrBlank() ||
            refreshedSession.expiresAt == null ||
            refreshedSession.expiresAt <= finishNow
        ) {
            return@withRefreshLock null
        }

        val activeSession = refreshedSession.copy(lastAccessedAt = finishNow)
        sessions.set(activeSession)
        activeSession
    }
    return if (refreshed != null) {
        KbffSessionResolution.Active(refreshed, transportId)
    } else {
        KbffSessionResolution.Unauthorized
    }
}

private suspend fun refreshWithAuthoritativeStorageOutcome(
    transportId: String,
    tracker: SessionTrackerById<KbffSession>,
    refreshStorage: KbffRefreshSessionStorage,
    oidcService: OidcService?,
    window: Int
): SessionRefreshCoordinator.RefreshOutcome {
    val lockNow = System.currentTimeMillis()
    val snapshot = refreshStorage.readRefreshSnapshot(transportId)
        ?: return awaitRemoteClaimOutcome(transportId, tracker, refreshStorage, window)

    val currentStored = deserializeValidSession(snapshot.value, tracker, lockNow)
        ?: return SessionRefreshCoordinator.RefreshOutcome.Failed
    if (isSessionAccessTokenFresh(currentStored, lockNow, window)) {
        return SessionRefreshCoordinator.RefreshOutcome.Refreshed(currentStored)
    }
    if (oidcService == null) {
        return SessionRefreshCoordinator.RefreshOutcome.Failed
    }

    val claim = refreshStorage.claimRefresh(transportId, snapshot.generation, snapshot.refreshGeneration)
        ?: return awaitRemoteClaimOutcome(transportId, tracker, refreshStorage, window)
    return executeClaimedRefresh(transportId, claim, tracker, refreshStorage, oidcService, lockNow)
}

private suspend fun executeClaimedRefresh(
    transportId: String,
    claim: com.knowledgespike.feature.kbff.domain.repository.KbffRefreshClaim,
    tracker: SessionTrackerById<KbffSession>,
    refreshStorage: KbffRefreshSessionStorage,
    oidcService: OidcService,
    lockNow: Long
): SessionRefreshCoordinator.RefreshOutcome {
    val claimedSession = deserializeValidSession(claim.value, tracker, lockNow)
    val refreshToken = claimedSession?.refreshToken?.takeIf { it.isNotBlank() }
    if (claimedSession == null || refreshToken == null) {
        logger.warn("Access token expired and claimed session cannot be refreshed")
        refreshStorage.invalidateRefresh(transportId, claim)
        return SessionRefreshCoordinator.RefreshOutcome.Failed
    }

    logger.info("Access token expired or about to expire, attempting coordinated refresh")
    val refreshedSession = try {
        performOidcRefresh(oidcService, refreshToken, claimedSession)
    } catch (cancelled: CancellationException) {
        refreshStorage.invalidateRefresh(transportId, claim)
        throw cancelled
    }
    val commitNow = System.currentTimeMillis()
    if (refreshedSession == null || !isSessionAccessTokenFresh(refreshedSession, commitNow, windowMillis = 0)) {
        refreshStorage.invalidateRefresh(transportId, claim)
        return SessionRefreshCoordinator.RefreshOutcome.Failed
    }

    val activeSession = refreshedSession.copy(lastAccessedAt = commitNow)
    val serialized = tracker.serializer.serialize(activeSession)
    if (!refreshStorage.commitRefresh(transportId, claim, serialized)) {
        logger.warn("Coordinated token refresh commit rejected (session revoked or superseded)")
        return SessionRefreshCoordinator.RefreshOutcome.Failed
    }
    return SessionRefreshCoordinator.RefreshOutcome.Refreshed(activeSession)
}

private fun deserializeValidSession(
    raw: String,
    tracker: SessionTrackerById<KbffSession>,
    nowMillis: Long
): KbffSession? = runCatching { tracker.serializer.deserialize(raw) }
    .getOrNull()
    ?.takeIf { it.hasValidSessionId() && !it.isExpired(nowMillis) }

private fun isSessionAccessTokenFresh(session: KbffSession, nowMillis: Long, windowMillis: Int): Boolean {
    val expiresAt = session.expiresAt ?: return false
    return session.hasValidSessionId() &&
        !session.isExpired(nowMillis) &&
        !session.accessToken.isNullOrBlank() &&
        expiresAt > nowMillis + windowMillis
}

private suspend fun awaitRemoteClaimOutcome(
    transportId: String,
    tracker: SessionTrackerById<KbffSession>,
    refreshStorage: KbffRefreshSessionStorage,
    window: Int
): SessionRefreshCoordinator.RefreshOutcome {
    val deadline = System.currentTimeMillis() + REMOTE_CLAIM_WAIT_MILLIS
    var attempts = 0
    while (true) {
        val now = System.currentTimeMillis()
        val snapshot = refreshStorage.readRefreshSnapshot(transportId)
        if (snapshot != null) {
            return evaluateRefreshSnapshot(snapshot, tracker, now, window)
        }
        if (refreshStorage.readClaimedSessionSnapshot(transportId) == null) {
            val finalSnapshot = refreshStorage.readRefreshSnapshot(transportId)
                ?: return SessionRefreshCoordinator.RefreshOutcome.Failed
            return evaluateRefreshSnapshot(finalSnapshot, tracker, System.currentTimeMillis(), window)
        }
        attempts += 1
        if (now >= deadline || attempts >= REMOTE_CLAIM_MAX_ATTEMPTS) {
            return SessionRefreshCoordinator.RefreshOutcome.ClaimedElsewhere
        }
        delay(REMOTE_CLAIM_POLL_MILLIS)
    }
}

private fun evaluateRefreshSnapshot(
    snapshot: com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSnapshot,
    tracker: SessionTrackerById<KbffSession>,
    nowMillis: Long,
    window: Int
): SessionRefreshCoordinator.RefreshOutcome {
    val session = deserializeValidSession(snapshot.value, tracker, nowMillis)
        ?: return SessionRefreshCoordinator.RefreshOutcome.Failed
    return if (isSessionAccessTokenFresh(session, nowMillis, minOf(window, 0))) {
        SessionRefreshCoordinator.RefreshOutcome.Refreshed(session)
    } else {
        SessionRefreshCoordinator.RefreshOutcome.Failed
    }
}

private const val REMOTE_CLAIM_WAIT_MILLIS = 200L
private const val REMOTE_CLAIM_POLL_MILLIS = 20L
private const val REMOTE_CLAIM_MAX_ATTEMPTS = 10

private suspend fun performOidcRefresh(
    oidcService: OidcService,
    refreshToken: String,
    session: KbffSession
): KbffSession? = try {
    oidcService.refreshTokens(refreshToken, session).fold(
        ifLeft = {
            logger.warn("Token refresh failed during proxy request")
            null
        },
        ifRight = { it }
    )
} catch (cancelled: CancellationException) {
    throw cancelled
} catch (error: Exception) {
    logger.warn("Token refresh failed during proxy request: {}", error::class.simpleName)
    null
}

/**
 * Builds a target URL from the configured upstream base and captured proxy path segments.
 *
 * Query parameters are copied separately and cannot change the path. Unsafe path segments and query
 * keys that collide with configured target keys are rejected.
 *
 * @param targetBaseUrl The base URL to which the proxy path and query parameters will be appended.
 * @param call The routing call containing the incoming path and query parameters.
 * @return The constructed target URL, or null if a path segment or query key is invalid.
 */
private fun buildTargetUrl(targetBaseUrl: String, call: RoutingCall): Url? {
    val pathSegments = call.pathParameters.getAll("proxy").orEmpty()
    if (pathSegments.any { !it.isSafeProxyPathSegment() }) return null
    val remainingPath = pathSegments.joinToString("/") { it.encodeURLPathPart() }
    val targetUrl = URLBuilder(targetBaseUrl)
    val configuredQueryKeys = targetUrl.parameters.names()
    if (call.request.queryParameters.names().any { it in configuredQueryKeys }) return null

    val built = targetUrl.apply {
        if (remainingPath.isNotEmpty()) {
            val currentPath = encodedPath.removeSuffix("/")
            val newPath = remainingPath.removePrefix("/")
            encodedPath = "$currentPath/$newPath"
        }
        parameters.appendAll(call.request.queryParameters)
    }.build()
    val baseNormalizedPath = runCatching { URI(targetBaseUrl).normalize().rawPath.orEmpty().removeSuffix("/") }.getOrNull() ?: return null
    val builtNormalizedPath = runCatching { URI(built.toString()).normalize().rawPath.orEmpty() }.getOrNull() ?: return null
    if (!builtNormalizedPath.isWithinBasePath(baseNormalizedPath)) return null
    return built
}

internal fun parseValidatedProxyContentType(contentTypeHeaders: List<String>): Result<ContentType?> {
    if (contentTypeHeaders.isEmpty()) return Result.success(null)
    if (contentTypeHeaders.size > 1) {
        return Result.failure(IllegalArgumentException("Multiple Content-Type headers are not allowed"))
    }
    val rawContentType = contentTypeHeaders.single()
    if (',' in rawContentType) {
        return Result.failure(IllegalArgumentException("Multiple Content-Type headers are not allowed"))
    }
    val parsed = runCatching { ContentType.parse(rawContentType) }.getOrNull()
        ?: return Result.failure(IllegalArgumentException("Invalid Content-Type header"))
    return Result.success(parsed)
}

private fun String.isSafeProxyPathSegment(): Boolean =
    isNotEmpty() &&
        this != "." &&
        this != ".." &&
        '/' !in this &&
        '\\' !in this &&
        '%' !in this &&
        ';' !in this &&
        none(Char::isISOControl)

/**
 * Executes a proxy request with the configured upstream and response resource limits.
 *
 * @param proxyHttpClient The isolated `HttpClient` used to prepare and execute the request.
 * @param targetUrl The `Url` to which the incoming request should be proxied.
 * @param call The incoming `ApplicationCall` that contains the headers, method, and body to forward.
 * @param session The `KbffSession` containing the access token used for authorization.
 */
private suspend fun executeProxyRequest(
    proxyHttpClient: HttpClient,
    endpoint: ProxyEndpoint,
    canonicalMethod: HttpMethod,
    targetUrl: Url,
    call: ApplicationCall,
    session: KbffSession,
    maxRequestBytes: Long,
    maxResponseBytes: Long,
    onResponseStarted: () -> Unit
) {
    val connectionHeaders = call.request.headers.getAll(HttpHeaders.Connection)
        .orEmpty()
        .flatMap { it.split(',') }
        .map { it.trim().lowercase() }
        .toSet()
    val contentTypeHeaders = if (HttpHeaders.ContentType.lowercase() in connectionHeaders) {
        emptyList()
    } else {
        call.request.headers.getAll(HttpHeaders.ContentType).orEmpty()
    }
    val requestContentType = parseValidatedProxyContentType(contentTypeHeaders).getOrElse { error ->
        call.respond(HttpStatusCode.BadRequest, error.message ?: "Invalid Content-Type header")
        return
    }
    val requestContentLength = if (HttpHeaders.ContentLength.lowercase() in connectionHeaders) {
        null
    } else {
        call.request.headers[HttpHeaders.ContentLength]
            ?.toLongOrNull()
            ?.takeIf { it >= 0 }
    }
    if (requestContentLength != null && requestContentLength > maxRequestBytes) {
        throw RequestSizeLimitExceededException()
    }
    val requestBody = if (canonicalMethod.value in SAFE_PROXY_METHODS) {
        null
    } else {
        readRequestBodyBounded(call.request.receiveChannel(), maxRequestBytes)
    }

    proxyHttpClient.prepareRequest {
        method = canonicalMethod
        url(targetUrl)
        headers {
            call.request.headers.forEach { name, values ->
                if (
                    name.lowercase() in PROXY_REQUEST_HEADERS &&
                    name.lowercase() !in connectionHeaders &&
                    !name.equals(HttpHeaders.AcceptEncoding, ignoreCase = true)
                ) {
                    values.forEach { value -> append(name, value) }
                }
            }
            append(HttpHeaders.AcceptEncoding, "identity")
            append(HttpHeaders.Authorization, "Bearer ${session.accessToken}")
        }
        if (requestBody != null) {
            setBody(
                object : OutgoingContent.ByteArrayContent() {
                    override val contentType: ContentType? = requestContentType
                    override val contentLength: Long = requestBody.size.toLong()

                    override fun bytes() = requestBody
                }
            )
        }
    }.execute { proxiedResponse ->
        val statusValue = proxiedResponse.status.value
        if (statusValue in 100..199) {
            proxiedResponse.bodyAsChannel().cancel()
            call.respond(HttpStatusCode.BadGateway, "Informational upstream responses are not supported")
            return@execute
        }
        if (canonicalMethod.value !in SAFE_PROXY_METHODS && statusValue in 300..399) {
            proxiedResponse.bodyAsChannel().cancel()
            call.respond(HttpStatusCode.BadGateway, "Upstream redirects are not allowed for unsafe requests")
            return@execute
        }
        val contentEncodings = proxiedResponse.headers.getAll(HttpHeaders.ContentEncoding)
            .orEmpty()
            .flatMap { it.split(',') }
            .map(String::trim)
            .filter(String::isNotEmpty)
        if (contentEncodings.any { !it.equals("identity", ignoreCase = true) }) {
            proxiedResponse.bodyAsChannel().cancel()
            call.respond(HttpStatusCode.BadGateway, "Encoded upstream responses are not supported")
            return@execute
        }
        val isBodylessStatus = statusValue == 204 || statusValue == 205 || statusValue == 304
        val isBodylessResponse = isBodylessStatus || canonicalMethod == HttpMethod.Head
        val contentLength = proxiedResponse.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        if (!isBodylessResponse && contentLength != null && contentLength > maxResponseBytes) {
            proxiedResponse.bodyAsChannel().cancel()
            call.respond(HttpStatusCode.BadGateway, "Upstream response exceeds the configured size limit")
            return@execute
        }

        val hasSafeType = proxiedResponse.hasSafeContentType()
        val download = !isBodylessResponse && !hasSafeType
        if (call.hasConflictingContentHeaders(download)) {
            proxiedResponse.bodyAsChannel().cancel()
            call.respond(HttpStatusCode.BadGateway, "Conflicting response security headers")
            return@execute
        }

        val stripEntityHeaders = isBodylessStatus || (canonicalMethod == HttpMethod.Head && !hasSafeType)
        forwardResponseHeaders(
            proxiedResponse = proxiedResponse,
            call = call,
            endpoint = endpoint,
            canonicalMethod = canonicalMethod,
            targetUrl = targetUrl,
            download = download,
            stripContentHeaders = download || stripEntityHeaders
        )
        if (isBodylessResponse) {
            proxiedResponse.bodyAsChannel().cancel()
            onResponseStarted()
            call.respond(
                object : OutgoingContent.NoContent() {
                    override val status: HttpStatusCode = proxiedResponse.status
                }
            )
        } else {
            call.respondBytesWriter(status = proxiedResponse.status) {
                onResponseStarted()
                copyResponseBody(proxiedResponse.bodyAsChannel(), this, maxResponseBytes)
            }
        }
    }
}

private suspend fun copyResponseBody(
    source: ByteReadChannel,
    destination: ByteWriteChannel,
    maxResponseBytes: Long
) {
    val buffer = ByteArray(8 * 1024)
    var copiedBytes = 0L
    while (true) {
        val remainingBytes = maxResponseBytes - copiedBytes
        val bytesAllowed = if (remainingBytes >= buffer.size) buffer.size else remainingBytes.toInt() + 1
        val bytesRead = source.readAvailable(buffer, 0, bytesAllowed)
        if (bytesRead < 0) return
        if (bytesRead == 0) continue
        val bytesToCopy = bytesRead.toLong().coerceAtMost(remainingBytes).toInt()
        if (bytesToCopy > 0) {
            destination.writeFully(buffer, 0, bytesToCopy)
            destination.flush()
            copiedBytes += bytesToCopy
        }
        if (bytesToCopy < bytesRead) {
            source.cancel()
            throw ResponseSizeLimitExceededException()
        }
    }
}

private class ResponseSizeLimitExceededException : IOException("Upstream response size limit exceeded")

private class RequestSizeLimitExceededException : IOException("Proxy request size limit exceeded")

private suspend fun readRequestBodyBounded(channel: ByteReadChannel, maxBytes: Long): ByteArray {
    val output = ByteArrayOutputStream(minOf(maxBytes, 8192L).toInt())
    val buffer = ByteArray(8192)
    var totalBytes = 0L
    while (!channel.isClosedForRead) {
        val read = channel.readAvailable(buffer, 0, minOf(buffer.size.toLong(), maxBytes - totalBytes + 1).toInt())
        if (read == -1) break
        if (read == 0) continue
        totalBytes += read
        if (totalBytes > maxBytes) {
            channel.cancel()
            throw RequestSizeLimitExceededException()
        }
        output.write(buffer, 0, read)
    }
    return output.toByteArray()
}

/**
 * Forwards a subset of response headers from a proxied HTTP response to the current application call response.
 *
 * @param proxiedResponse The HttpResponse object representing the response from the proxied server.
 * @param call The ApplicationCall representing the current client-server interaction within the application.
 */
private fun forwardResponseHeaders(
    proxiedResponse: HttpResponse,
    call: ApplicationCall,
    endpoint: ProxyEndpoint,
    canonicalMethod: HttpMethod,
    targetUrl: Url,
    download: Boolean,
    stripContentHeaders: Boolean = download
) {
    val connectionHeaders = proxiedResponse.headers.getAll(HttpHeaders.Connection)
        .orEmpty()
        .flatMap { it.split(',') }
        .map { it.trim().lowercase() }
        .toSet()

    proxiedResponse.headers.forEach { key, values ->
        val lowerKey = key.lowercase()
        if (
            lowerKey in FORWARDED_RESPONSE_HEADERS &&
            lowerKey !in connectionHeaders &&
            !(stripContentHeaders && lowerKey in setOf(HttpHeaders.ContentDisposition.lowercase(), HttpHeaders.ContentType.lowercase()))
        ) {
            if (lowerKey == HttpHeaders.Location.lowercase()) {
                if (values.size == 1 && canonicalMethod.value in SAFE_PROXY_METHODS) {
                    sanitizeUpstreamLocation(values.single(), endpoint, targetUrl)?.let { safeLocation ->
                        call.response.headers.append(HttpHeaders.Location, safeLocation)
                    }
                }
            } else {
                values.forEach { value ->
                    call.response.headers.append(key, value)
                }
            }
        }
    }

    if (call.response.headers["X-Content-Type-Options"] == null) {
        call.response.headers.append("X-Content-Type-Options", "nosniff")
    }
    if (download) {
        call.response.headers.append(HttpHeaders.ContentType, "application/octet-stream")
        call.response.headers.append(HttpHeaders.ContentDisposition, "attachment")
        call.response.headers.append("Content-Security-Policy", "default-src 'none'; sandbox")
    }
}

private fun HttpResponse.hasSafeContentType(): Boolean {
    val nominatedHeaders = headers.getAll(HttpHeaders.Connection).orEmpty()
        .flatMap { it.split(',') }
        .map { it.trim().lowercase() }
    if (HttpHeaders.ContentType.lowercase() in nominatedHeaders) return false
    val values = headers.getAll(HttpHeaders.ContentType).orEmpty()
    if (values.size != 1) return false
    val mediaType = values.single().substringBefore(';').trim().lowercase()
    return mediaType in SAFE_RESPONSE_CONTENT_TYPES
}

private fun ApplicationCall.hasConflictingContentHeaders(download: Boolean): Boolean {
    val headers = response.headers
    val contentTypeOptions = headers.values("X-Content-Type-Options").orEmpty()
    return headers[HttpHeaders.ContentType] != null ||
        contentTypeOptions.any { !it.equals("nosniff", ignoreCase = true) } ||
        (download && headers[HttpHeaders.ContentDisposition] != null)
}

internal fun sanitizeUpstreamLocation(rawLocation: String, endpoint: ProxyEndpoint, targetUrl: Url): String? {
    val locationUri = resolveSafeRedirect(rawLocation, targetUrl) ?: return null
    val endpointUri = runCatching { URI(endpoint.targetUrl) }.getOrNull() ?: return null
    if (!endpointUri.hasSameOrigin(locationUri)) {
        logger.warn("Stripped disallowed upstream Location header for proxy endpoint {}", endpoint.path)
        return null
    }
    val rewrittenPath = rewriteUpstreamLocationPath(endpoint, endpointUri, locationUri) ?: return null
    val query = locationUri.rawQuery?.let { "?$it" }.orEmpty()
    val fragment = locationUri.rawFragment?.let { "#$it" }.orEmpty()
    return "$rewrittenPath$query$fragment"
}

private fun rewriteUpstreamLocationPath(endpoint: ProxyEndpoint, endpointUri: URI, locationUri: URI): String? {
    val basePath = endpointUri.rawPath.orEmpty().removeSuffix("/")
    val locPath = locationUri.rawPath.orEmpty()
    if (!basePath.isSafeRedirectPath() || !locPath.isSafeRedirectPath() || !locPath.isWithinBasePath(basePath)) return null
    val relativeTail = if (basePath.isEmpty()) locPath else locPath.removePrefix(basePath)
    val trimmedPath = endpoint.path.trim('/')
    val bffPrefix = if (trimmedPath.isEmpty()) "" else "/$trimmedPath"
    if (bffPrefix.isNotEmpty() && !bffPrefix.isSafeRedirectPath()) return null
    val normalizedTail = if (relativeTail.isEmpty() || relativeTail.startsWith("/")) relativeTail else "/$relativeTail"
    val rewrittenPath = "$bffPrefix$normalizedTail".ifEmpty { "/" }
    return rewrittenPath.takeIf { it.startsWith("/") && !it.startsWith("//") && it.isSafeRedirectPath() }
}

private fun resolveSafeRedirect(rawLocation: String, targetUrl: Url): URI? {
    val candidate = rawLocation.trim()
    if (!isSafeLocationSyntax(candidate)) return null
    val reference = runCatching { URI(candidate) }.getOrNull() ?: return null
    if (reference.rawAuthority != null && !reference.isAbsolute) return null
    if (!reference.rawPath.orEmpty().isSafeRedirectPath()) return null
    val requestUri = runCatching { URI(targetUrl.toString()) }.getOrNull() ?: return null
    val location = runCatching { requestUri.resolve(reference) }.getOrNull() ?: return null
    return location.takeIf {
        it.scheme?.lowercase() in setOf("http", "https") && it.rawUserInfo == null && !it.host.isNullOrBlank()
    }
}

private fun isSafeLocationSyntax(candidate: String): Boolean =
    candidate.isNotEmpty() && candidate.none(Char::isISOControl) && '\\' !in candidate

private fun String.isSafeRedirectPath(): Boolean =
    '%' !in this && '\\' !in this && ';' !in this && "//" !in this &&
        split('/').none { it == "." || it == ".." }

private fun URI.hasSameOrigin(other: URI): Boolean =
    scheme.equals(other.scheme, ignoreCase = true) &&
        host.equals(other.host, ignoreCase = true) &&
        effectivePort(scheme, port) == effectivePort(other.scheme, other.port)

private fun String.isWithinBasePath(basePath: String): Boolean =
    basePath.isEmpty() || startsWith("$basePath/") || this == basePath

private fun effectivePort(scheme: String, port: Int): Int = when {
    port >= 0 -> port
    scheme.equals("https", ignoreCase = true) -> 443
    scheme.equals("http", ignoreCase = true) -> 80
    else -> -1
}

private fun ApplicationCall.disableCaching() {
    response.headers.append(HttpHeaders.CacheControl, "no-store")
}

private val FORWARDED_RESPONSE_HEADERS = setOf(
    HttpHeaders.ContentType.lowercase(),
    HttpHeaders.ContentEncoding.lowercase(),
    HttpHeaders.Location.lowercase(),
    HttpHeaders.Allow.lowercase(),
    HttpHeaders.RetryAfter.lowercase(),
    HttpHeaders.ContentRange.lowercase(),
    HttpHeaders.AcceptRanges.lowercase(),
    HttpHeaders.ETag.lowercase(),
    HttpHeaders.LastModified.lowercase(),
    HttpHeaders.ContentDisposition.lowercase(),
    HttpHeaders.Vary.lowercase()
)

private val SAFE_RESPONSE_CONTENT_TYPES = setOf(
    "application/json",
    "application/problem+json",
    "text/plain",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp"
)
private val SAFE_PROXY_METHODS = setOf("GET", "HEAD", "OPTIONS")

private val PROXY_REQUEST_HEADERS = setOf(
    HttpHeaders.Accept.lowercase(),
    HttpHeaders.AcceptEncoding.lowercase(),
    HttpHeaders.AcceptLanguage.lowercase(),
    HttpHeaders.CacheControl.lowercase(),
    HttpHeaders.ContentLanguage.lowercase(),
    HttpHeaders.IfMatch.lowercase(),
    HttpHeaders.IfModifiedSince.lowercase(),
    HttpHeaders.IfNoneMatch.lowercase(),
    HttpHeaders.IfRange.lowercase(),
    HttpHeaders.IfUnmodifiedSince.lowercase(),
    HttpHeaders.Range.lowercase(),
    HttpHeaders.UserAgent.lowercase()
)
