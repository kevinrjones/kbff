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
import com.knowledgespike.feature.kbff.presentation.auth.verifyCsrfToken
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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import org.slf4j.LoggerFactory
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.route.KbffProxyRoutes")

internal val KbffRefreshCoordinatorKey = AttributeKey<SessionRefreshCoordinator>("KbffRefreshCoordinator")

internal data class SessionIsolationKey(
    val transportId: String,
    val sessionId: String
) {
    init {
        require(transportId.isNotBlank()) { "transportId must not be blank" }
        require(sessionId.isNotBlank()) { "sessionId must not be blank" }
    }
}

internal class PerSessionConcurrencyLimiter(private val maxPerSession: Int) {
    private val inFlight = HashMap<SessionIsolationKey, Int>()

    fun tryAcquire(key: SessionIsolationKey): Boolean = synchronized(inFlight) {
        val count = inFlight[key] ?: 0
        if (count >= maxPerSession) return@synchronized false
        inFlight[key] = count + 1
        true
    }

    fun release(key: SessionIsolationKey) = synchronized(inFlight) {
        val count = inFlight[key] ?: return@synchronized
        if (count <= 1) inFlight.remove(key) else inFlight[key] = count - 1
    }
}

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
                    if (entry.refreshFailedUntil > now) return@withLock null
                    val validCached = entry.refreshedSession?.takeIf {
                        entry.cacheExpiresAt > now && (expectedSessionId == null || it.sessionId == expectedSessionId)
                    }
                    entry.invalidationEpoch to validCached
                }
                val isInvalidated = {
                    synchronized(entries) { entry.invalidationEpoch != startEpoch }
                }
                val result = block(cached, isInvalidated)
                synchronized(entries) {
                    val now = clockMillis()
                    if (entry.invalidationEpoch != startEpoch) {
                        entry.refreshedSession = null
                        entry.cacheExpiresAt = 0L
                        entry.refreshFailedUntil = maxOf(entry.refreshFailedUntil, now + FAILED_REFRESH_CACHE_MILLIS)
                        null
                    } else if (result != null && result.hasValidSessionId()) {
                        entry.refreshedSession = result
                        entry.cacheExpiresAt = now + REFRESH_RESULT_CACHE_MILLIS
                        entry.refreshFailedUntil = 0L
                        result
                    } else {
                        entry.refreshedSession = null
                        entry.cacheExpiresAt = now + FAILED_REFRESH_CACHE_MILLIS
                        entry.refreshFailedUntil = entry.cacheExpiresAt
                        null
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

fun Route.kbffProxyRoutes(
    configuration: KbffConfiguration,
    httpClient: HttpClient,
    oidcService: OidcService,
) {
    val config = configuration.snapshot().apply { validate() }
    val concurrencyLimiter = Semaphore(config.proxy.maxConcurrentRequests)
    val perSessionLimiter = PerSessionConcurrencyLimiter(config.proxy.maxConcurrentRequestsPerSession)
    val refreshCoordinator = application.attributes.computeIfAbsent(KbffRefreshCoordinatorKey) {
        SessionRefreshCoordinator()
    }
    val proxyHttpClient = HttpClient(httpClient.engine) {
        followRedirects = false
    }
    application.monitor.subscribe(ApplicationStopped) {
        proxyHttpClient.close()
    }

    config.proxy.endpoints.forEach { endpoint ->
        val path = endpoint.path.removePrefix("/")
        route("/$path/{proxy...}") {
            handle {
                call.handleProxyRequest(
                    config,
                    endpoint,
                    proxyHttpClient,
                    oidcService,
                    concurrencyLimiter,
                    perSessionLimiter,
                    refreshCoordinator
                )
            }
        }
    }
}

private suspend fun RoutingCall.handleProxyRequest(
    configuration: KbffConfiguration,
    endpoint: ProxyEndpoint,
    proxyHttpClient: HttpClient,
    oidcService: OidcService,
    concurrencyLimiter: Semaphore,
    perSessionLimiter: PerSessionConcurrencyLimiter,
    refreshCoordinator: SessionRefreshCoordinator
) {
    logger.debug("Handling proxy request for endpoint {}", endpoint.path)
    disableCaching()
    if (!isProxyMethodAllowed(request.httpMethod.value, endpoint)) {
        respond(HttpStatusCode.MethodNotAllowed, "HTTP method is not enabled for this proxy endpoint")
        return
    }
    if (!verifyCsrfToken(configuration)) {
        logger.warn("Proxy request for endpoint {} rejected due to invalid CSRF", endpoint.path)
        respondCsrfRejected()
        return
    }

    val session = requireAuthenticatedSession(requireUnexpiredAccessToken = false) ?: return
    val transportId = resolveKbffTransportSessionId()
    if (transportId == null || !session.hasValidSessionId()) {
        sessions.clear<KbffSession>()
        respondUnauthorized()
        return
    }
    val targetUrl = resolveProxyTarget(this, configuration, endpoint) ?: return
    executeProxyWithLimits(
        call = this,
        endpoint = endpoint,
        targetUrl = targetUrl,
        session = session,
        transportId = transportId,
        proxyHttpClient = proxyHttpClient,
        configuration = configuration,
        concurrencyLimiter = concurrencyLimiter,
        perSessionLimiter = perSessionLimiter,
        oidcService = oidcService,
        refreshCoordinator = refreshCoordinator
    )
}

private fun isProxyMethodAllowed(method: String, endpoint: ProxyEndpoint): Boolean {
    val normalizedMethod = method.uppercase()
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

private suspend fun executeProxyWithLimits(
    call: ApplicationCall,
    endpoint: ProxyEndpoint,
    targetUrl: Url,
    session: KbffSession,
    transportId: String,
    proxyHttpClient: HttpClient,
    configuration: KbffConfiguration,
    concurrencyLimiter: Semaphore,
    perSessionLimiter: PerSessionConcurrencyLimiter,
    oidcService: OidcService,
    refreshCoordinator: SessionRefreshCoordinator
) {
    val isolationKey = SessionIsolationKey(transportId = transportId, sessionId = session.sessionId)
    if (!perSessionLimiter.tryAcquire(isolationKey)) {
        call.respond(HttpStatusCode.TooManyRequests, "Too many concurrent requests for this session")
        return
    }

    var responseStarted = false
    var globalPermitAcquired = false
    try {
        withTimeout(configuration.proxy.requestTimeoutMillis) {
            val tracker = call.resolveKbffSessionTracker()
            val refreshStorage = tracker?.storage as? KbffRefreshSessionStorage
            val currentSession = ensureValidSession(
                call = call,
                session = session,
                transportId = transportId,
                tracker = tracker,
                refreshStorage = refreshStorage,
                oidcService = oidcService,
                refreshCoordinator = refreshCoordinator
            )
            if (currentSession != null) {
                if (refreshStorage == null && !isStandardSessionStorageActive(tracker, transportId)) {
                    refreshCoordinator.invalidate(transportId)
                    call.sessions.clear<KbffSession>()
                    call.respondUnauthorized()
                    return@withTimeout
                }
                if (!concurrencyLimiter.tryAcquire()) {
                    call.respond(HttpStatusCode.ServiceUnavailable, "Proxy capacity is full")
                    return@withTimeout
                }
                globalPermitAcquired = true
                executeProxyRequest(
                    proxyHttpClient = proxyHttpClient,
                    endpoint = endpoint,
                    targetUrl = targetUrl,
                    call = call,
                    session = currentSession,
                    maxRequestBytes = configuration.proxy.maxRequestBytes,
                    maxResponseBytes = configuration.proxy.maxResponseBytes
                ) { responseStarted = true }
            }
        }
    } catch (timeout: TimeoutCancellationException) {
        logger.warn("Proxy request for endpoint {} exceeded its timeout", endpoint.path)
        if (!responseStarted) call.respond(HttpStatusCode.GatewayTimeout, "Proxy request timed out")
    } catch (_: ResponseSizeLimitExceededException) {
        logger.warn("Proxy response for endpoint {} exceeded its size limit", endpoint.path)
    } catch (_: RequestSizeLimitExceededException) {
        if (!responseStarted) call.respond(HttpStatusCode.PayloadTooLarge, "Request body exceeds the configured size limit")
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (exception: Exception) {
        logger.error(
            "Proxy request failed for endpoint {} with error {}",
            endpoint.path,
            exception::class.simpleName
        )
        if (!responseStarted) call.respond(HttpStatusCode.BadGateway, "Downstream API unavailable")
    } finally {
        if (globalPermitAcquired) concurrencyLimiter.release()
        perSessionLimiter.release(isolationKey)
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

/**
 * Ensures that the provided session is valid, refreshing the access token if necessary.
 * If the token is close to expiration or already expired and a refresh token is available,
 * this method attempts to refresh the session and updates it in the current call.
 *
 * @param call The [ApplicationCall] representing the current context of the HTTP call.
 * @param session The current [KbffSession], containing session and token details.
 * @param oidcService The [OidcService] used to handle token refresh operations.
 * @param window The time window in milliseconds to determine if a token is considered close to expiration.
 *               Defaults to 10000 milliseconds if not specified.
 * @return The updated [KbffSession] if the session was refreshed successfully, or the original session if no refresh occurred.
 */
private suspend fun ensureValidSession(
    call: ApplicationCall,
    session: KbffSession,
    transportId: String,
    tracker: SessionTrackerById<KbffSession>?,
    refreshStorage: KbffRefreshSessionStorage?,
    oidcService: OidcService,
    refreshCoordinator: SessionRefreshCoordinator,
    window: Int = 10000,
): KbffSession? {
    if (!session.hasValidSessionId() || transportId.isBlank()) {
        call.sessions.clear<KbffSession>()
        call.respondUnauthorized()
        return null
    }
    val now = System.currentTimeMillis()
    val expiresAt = session.expiresAt
    val mustRefresh = expiresAt == null || expiresAt <= now + window
    if (!mustRefresh) {
        return session
    }

    val refreshed = refreshCoordinator.withRefreshLock(transportId, session.sessionId) { cachedRefreshed, isInvalidated ->
        val lockNow = System.currentTimeMillis()
        if (refreshStorage != null && tracker != null) {
            return@withRefreshLock refreshWithAuthoritativeStorage(
                transportId = transportId,
                tracker = tracker,
                refreshStorage = refreshStorage,
                oidcService = oidcService,
                lockNow = lockNow,
                window = window
            )
        }

        if (isInvalidated() || !isStandardSessionStorageActive(tracker, transportId)) {
            return@withRefreshLock null
        }

        if (
            cachedRefreshed != null &&
            cachedRefreshed.hasValidSessionId() &&
            !cachedRefreshed.isExpired(lockNow) &&
            !cachedRefreshed.accessToken.isNullOrBlank() &&
            cachedRefreshed.expiresAt != null &&
            cachedRefreshed.expiresAt > lockNow + window
        ) {
            return@withRefreshLock cachedRefreshed
        }

        val currentStored = cachedRefreshed?.takeUnless { it.isExpired(lockNow) }
            ?: call.sessions.get<KbffSession>()?.takeUnless { it.isExpired(lockNow) }
            ?: session.takeUnless { it.isExpired(lockNow) }
            ?: return@withRefreshLock null
        val currentExpiresAt = currentStored.expiresAt
        if (
            !currentStored.accessToken.isNullOrBlank() &&
            currentExpiresAt != null &&
            currentExpiresAt > lockNow + window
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
            call.sessions.clear<KbffSession>()
            return@withRefreshLock null
        }

        val activeSession = refreshedSession.copy(lastAccessedAt = finishNow)
        call.sessions.set(activeSession)
        activeSession
    }
    if (refreshed == null) {
        call.sessions.clear<KbffSession>()
        call.respondUnauthorized()
    }
    return refreshed
}

private suspend fun refreshWithAuthoritativeStorage(
    transportId: String,
    tracker: SessionTrackerById<KbffSession>,
    refreshStorage: KbffRefreshSessionStorage,
    oidcService: OidcService,
    lockNow: Long,
    window: Int
): KbffSession? {
    val snapshot = refreshStorage.readRefreshSnapshot(transportId) ?: return null
    val currentStored = runCatching { tracker.serializer.deserialize(snapshot.value) }.getOrNull() ?: return null
    if (currentStored.isExpired(lockNow)) return null

    val currentExpiresAt = currentStored.expiresAt
    if (
        !currentStored.accessToken.isNullOrBlank() &&
        currentExpiresAt != null &&
        currentExpiresAt > lockNow + window
    ) {
        return currentStored
    }

    val claim = refreshStorage.claimRefresh(transportId, snapshot.generation, snapshot.refreshGeneration)
        ?: return null
    val claimedSession = runCatching { tracker.serializer.deserialize(claim.value) }.getOrNull()
    val refreshToken = claimedSession?.refreshToken
    if (claimedSession == null || claimedSession.isExpired(lockNow) || refreshToken.isNullOrBlank()) {
        logger.warn("Access token expired and claimed session cannot be refreshed")
        refreshStorage.invalidateRefresh(transportId, claim)
        return null
    }

    logger.info("Access token expired or about to expire, attempting coordinated refresh")
    val refreshedSession = try {
        performOidcRefresh(oidcService, refreshToken, claimedSession)
    } catch (cancelled: CancellationException) {
        refreshStorage.invalidateRefresh(transportId, claim)
        throw cancelled
    }
    val commitNow = System.currentTimeMillis()
    if (
        refreshedSession == null ||
        refreshedSession.isExpired(commitNow) ||
        refreshedSession.accessToken.isNullOrBlank() ||
        refreshedSession.expiresAt == null ||
        refreshedSession.expiresAt <= commitNow
    ) {
        refreshStorage.invalidateRefresh(transportId, claim)
        return null
    }

    val activeSession = refreshedSession.copy(lastAccessedAt = commitNow)
    val serialized = tracker.serializer.serialize(activeSession)
    if (!refreshStorage.commitRefresh(transportId, claim, serialized)) {
        logger.warn("Coordinated token refresh commit rejected (session revoked or superseded)")
        return null
    }
    return activeSession
}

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
    val requestBody = if (
        call.request.httpMethod == HttpMethod.Get ||
        call.request.httpMethod == HttpMethod.Head ||
        call.request.httpMethod == HttpMethod.Options
    ) {
        null
    } else {
        readRequestBodyBounded(call.request.receiveChannel(), maxRequestBytes)
    }

    proxyHttpClient.prepareRequest {
        method = call.request.httpMethod
        url(targetUrl)
        headers {
            call.request.headers.forEach { name, values ->
                if (name.lowercase() in PROXY_REQUEST_HEADERS && name.lowercase() !in connectionHeaders) {
                    values.forEach { value -> append(name, value) }
                }
            }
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
        if (call.request.httpMethod.value !in SAFE_PROXY_METHODS && proxiedResponse.status.value in 300..399) {
            call.respond(HttpStatusCode.BadGateway, "Upstream redirects are not allowed for unsafe requests")
            return@execute
        }
        val contentLength = proxiedResponse.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        if (contentLength != null && contentLength > maxResponseBytes) {
            call.respond(HttpStatusCode.BadGateway, "Upstream response exceeds the configured size limit")
            return@execute
        }

        val download = !proxiedResponse.hasSafeContentType()
        if (call.hasConflictingContentHeaders(download)) {
            call.respond(HttpStatusCode.BadGateway, "Conflicting response security headers")
            return@execute
        }

        forwardResponseHeaders(proxiedResponse, call, endpoint, targetUrl, download)
        call.respondBytesWriter(status = proxiedResponse.status) {
            onResponseStarted()
            copyResponseBody(proxiedResponse.bodyAsChannel(), this, maxResponseBytes)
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
    targetUrl: Url,
    download: Boolean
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
            !(download && lowerKey in setOf(HttpHeaders.ContentDisposition.lowercase(), HttpHeaders.ContentType.lowercase()))
        ) {
            if (lowerKey == HttpHeaders.Location.lowercase()) {
                if (values.size == 1 && call.request.httpMethod.value in SAFE_PROXY_METHODS) {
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

private fun sanitizeUpstreamLocation(rawLocation: String, endpoint: ProxyEndpoint, targetUrl: Url): String? {
    val locationUri = resolveSafeRedirect(rawLocation, targetUrl) ?: return null
    val endpointUri = runCatching { URI(endpoint.targetUrl) }.getOrNull() ?: return null
    if (!endpointUri.hasSameOrigin(locationUri)) {
        logger.warn("Stripped disallowed upstream Location header for proxy endpoint {}", endpoint.path)
        return null
    }

    val basePath = endpointUri.rawPath.orEmpty().removeSuffix("/")
    val locPath = locationUri.rawPath.orEmpty()
    if (!basePath.isSafeRedirectPath() || !locPath.isSafeRedirectPath() || !locPath.isWithinBasePath(basePath)) return null
    val relativeTail = if (basePath.isEmpty()) locPath else locPath.removePrefix(basePath)
    val trimmedPath = endpoint.path.trim('/')
    val bffPrefix = if (trimmedPath.isEmpty()) "" else "/$trimmedPath"
    if (bffPrefix.isNotEmpty() && !bffPrefix.isSafeRedirectPath()) return null
    val normalizedTail = when {
        relativeTail.isEmpty() -> ""
        relativeTail.startsWith("/") -> relativeTail
        else -> "/$relativeTail"
    }
    val rewrittenPath = "$bffPrefix$normalizedTail".ifEmpty { "/" }
    if (!rewrittenPath.startsWith("/") || rewrittenPath.startsWith("//") || !rewrittenPath.isSafeRedirectPath()) {
        return null
    }
    val query = locationUri.rawQuery?.let { "?$it" }.orEmpty()
    val fragment = locationUri.rawFragment?.let { "#$it" }.orEmpty()
    return "$rewrittenPath$query$fragment"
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
