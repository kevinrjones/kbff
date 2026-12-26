package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.ProxyEndpoint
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
import java.io.IOException
import java.net.URI

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.route.KbffProxyRoutes")

private class SessionRefreshCoordinator {
    private class Entry(
        val mutex: Mutex = Mutex(),
        var waiters: Int = 0,
        var refreshedSession: KbffSession? = null
    )

    private val entries = HashMap<String, Entry>()

    suspend fun withRefreshLock(
        sessionId: String,
        block: suspend (cachedRefreshed: KbffSession?) -> KbffSession?
    ): KbffSession? {
        val entry = synchronized(entries) {
            entries.getOrPut(sessionId) { Entry() }.also { it.waiters += 1 }
        }
        return try {
            entry.mutex.withLock {
                val result = block(entry.refreshedSession)
                if (result != null) {
                    entry.refreshedSession = result
                }
                result
            }
        } finally {
            synchronized(entries) {
                entry.waiters -= 1
                if (entry.waiters == 0) {
                    entries.remove(sessionId, entry)
                }
            }
        }
    }
}

fun Route.kbffProxyRoutes(
    configuration: KbffConfiguration,
    httpClient: HttpClient,
    oidcService: OidcService,
) {
    configuration.validate()
    val concurrencyLimiter = Semaphore(configuration.proxy.maxConcurrentRequests)
    val refreshCoordinator = SessionRefreshCoordinator()
    val proxyHttpClient = HttpClient(httpClient.engine) {
        followRedirects = false
    }
    application.monitor.subscribe(ApplicationStopped) {
        proxyHttpClient.close()
    }

    configuration.proxy.endpoints.forEach { endpoint ->
        val path = endpoint.path.removePrefix("/")
        route("/$path/{proxy...}") {
            handle {
                call.handleProxyRequest(
                    configuration,
                    endpoint,
                    proxyHttpClient,
                    oidcService,
                    concurrencyLimiter,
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
    refreshCoordinator: SessionRefreshCoordinator
) {
    logger.debug("Handling proxy request for endpoint {}", endpoint.path)
    if (!isSafeProxyMethodAllowed(request.httpMethod.value, endpoint.safeMethods)) {
        respond(HttpStatusCode.MethodNotAllowed, "HTTP method is not enabled for this proxy endpoint")
        return
    }
    if (!verifyCsrfToken(configuration)) {
        logger.warn("Proxy request for endpoint {} rejected due to invalid CSRF", endpoint.path)
        respondCsrfRejected()
        return
    }

    val session = requireAuthenticatedSession(requireUnexpiredAccessToken = false) ?: return
    disableCaching()
    val currentSession = ensureValidSession(this, session, oidcService, refreshCoordinator) ?: return
    val targetUrl = resolveProxyTarget(this, configuration, endpoint) ?: return
    executeProxyWithLimits(
        call = this,
        endpoint = endpoint,
        targetUrl = targetUrl,
        session = currentSession,
        proxyHttpClient = proxyHttpClient,
        configuration = configuration,
        concurrencyLimiter = concurrencyLimiter
    )
}

private fun isSafeProxyMethodAllowed(method: String, allowedSafeMethods: Set<String>): Boolean {
    val normalizedMethod = method.uppercase()
    return normalizedMethod !in SAFE_PROXY_METHODS || normalizedMethod in allowedSafeMethods
}

private suspend fun resolveProxyTarget(
    call: RoutingCall,
    configuration: KbffConfiguration,
    endpoint: ProxyEndpoint
): Url? {
    val targetUrl = buildTargetUrl(endpoint.targetUrl, call)
    if (targetUrl == null) {
        call.respond(HttpStatusCode.BadRequest, "Invalid proxy path")
        return null
    }

    val trustedHosts = configuration.proxy.endpoints.mapNotNull { configuredEndpoint ->
        runCatching { URI(configuredEndpoint.targetUrl).host }
            .onFailure { logger.warn("Failed to parse configured proxy endpoint {}", configuredEndpoint.path) }
            .getOrNull()
    }.distinct()
    if (!UriUtils.isTrustedInternalTarget(targetUrl.toString(), trustedHosts)) {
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
    proxyHttpClient: HttpClient,
    configuration: KbffConfiguration,
    concurrencyLimiter: Semaphore
) {
    if (!concurrencyLimiter.tryAcquire()) {
        call.respond(HttpStatusCode.ServiceUnavailable, "Proxy capacity is full")
        return
    }

    var responseStarted = false
    try {
        withTimeout(configuration.proxy.requestTimeoutMillis) {
            executeProxyRequest(
                proxyHttpClient = proxyHttpClient,
                endpoint = endpoint,
                targetUrl = targetUrl,
                call = call,
                session = session,
                maxResponseBytes = configuration.proxy.maxResponseBytes
            ) { responseStarted = true }
        }
    } catch (timeout: TimeoutCancellationException) {
        logger.warn("Proxy request for endpoint {} exceeded its timeout", endpoint.path)
        if (!responseStarted) call.respond(HttpStatusCode.GatewayTimeout, "Proxy request timed out")
    } catch (_: ResponseSizeLimitExceededException) {
        logger.warn("Proxy response for endpoint {} exceeded its size limit", endpoint.path)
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
        concurrencyLimiter.release()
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
    oidcService: OidcService,
    refreshCoordinator: SessionRefreshCoordinator,
    window: Int = 10000,
): KbffSession? {
    val now = System.currentTimeMillis()
    val expiresAt = session.expiresAt
    val mustRefresh = expiresAt == null || expiresAt <= now + window
    if (!mustRefresh) {
        val activeSession = session.copy(lastAccessedAt = now)
        call.sessions.set(activeSession)
        return activeSession
    }

    val refreshToken = session.refreshToken
    if (refreshToken.isNullOrBlank()) {
        logger.warn("Access token expired and no refresh token is available")
        call.sessions.clear<KbffSession>()
        call.respondUnauthorized()
        return null
    }

    return refreshCoordinator.withRefreshLock(session.sessionId) { cachedRefreshed ->
        val lockNow = System.currentTimeMillis()
        if (
            cachedRefreshed != null &&
            !cachedRefreshed.accessToken.isNullOrBlank() &&
            cachedRefreshed.expiresAt != null &&
            cachedRefreshed.expiresAt > lockNow + window
        ) {
            val activeSession = cachedRefreshed.copy(lastAccessedAt = lockNow)
            call.sessions.set(activeSession)
            return@withRefreshLock activeSession
        }

        val currentStored = call.sessions.get<KbffSession>() ?: session
        val currentExpiresAt = currentStored.expiresAt
        if (
            !currentStored.accessToken.isNullOrBlank() &&
            currentExpiresAt != null &&
            currentExpiresAt > lockNow + window
        ) {
            val activeSession = currentStored.copy(lastAccessedAt = lockNow)
            call.sessions.set(activeSession)
            return@withRefreshLock activeSession
        }

        logger.info("Access token expired or about to expire, attempting refresh")
        val refreshedSession = try {
            oidcService.refreshTokens(refreshToken, currentStored).fold(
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
        if (
            refreshedSession == null || refreshedSession.accessToken.isNullOrBlank() ||
            refreshedSession.expiresAt == null || refreshedSession.expiresAt <= lockNow
        ) {
            call.sessions.clear<KbffSession>()
            call.respondUnauthorized()
            return@withRefreshLock null
        }

        val activeSession = refreshedSession.copy(lastAccessedAt = lockNow)
        call.sessions.set(activeSession)
        activeSession
    }
}

/**
 * Builds a target URL from the configured upstream base and captured proxy path segments.
 *
 * Query parameters are copied separately and cannot change the path. Unsafe path segments are rejected.
 *
 * @param targetBaseUrl The base URL to which the proxy path and query parameters will be appended.
 * @param call The routing call containing the incoming path and query parameters.
 * @return The constructed target URL, or null if a path segment is unsafe.
 */
private fun buildTargetUrl(targetBaseUrl: String, call: RoutingCall): Url? {
    val pathSegments = call.pathParameters.getAll("proxy").orEmpty()
    if (pathSegments.any { !it.isSafeProxyPathSegment() }) return null
    val remainingPath = pathSegments.joinToString("/") { it.encodeURLPathPart() }

    return URLBuilder(targetBaseUrl).apply {
        if (remainingPath.isNotEmpty()) {
            val currentPath = encodedPath.removeSuffix("/")
            val newPath = remainingPath.removePrefix("/")
            encodedPath = "$currentPath/$newPath"
        }
        parameters.appendAll(call.request.queryParameters)
    }.build()
}

private fun String.isSafeProxyPathSegment(): Boolean =
    isNotEmpty() &&
        this != "." &&
        this != ".." &&
        '/' !in this &&
        '\\' !in this &&
        '%' !in this &&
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
    maxResponseBytes: Long,
    onResponseStarted: () -> Unit
) {
    val connectionHeaders = call.request.headers.getAll(HttpHeaders.Connection)
        .orEmpty()
        .flatMap { it.split(',') }
        .map { it.trim().lowercase() }
        .toSet()
    val requestContentType = if (HttpHeaders.ContentType.lowercase() in connectionHeaders) {
        null
    } else {
        call.request.headers[HttpHeaders.ContentType]?.let { runCatching { ContentType.parse(it) }.getOrNull() }
    }
    val requestContentLength = if (HttpHeaders.ContentLength.lowercase() in connectionHeaders) {
        null
    } else {
        call.request.headers[HttpHeaders.ContentLength]
            ?.toLongOrNull()
            ?.takeIf { it >= 0 }
    }
    val requestBody = call.request.receiveChannel()

    proxyHttpClient.prepareRequest {
        method = call.request.httpMethod
        url(targetUrl)
        headers {
            call.request.headers.forEach { name, values ->
                if (name.lowercase() in PROXY_REQUEST_HEADERS && name.lowercase() !in connectionHeaders) {
                    values.forEach { value -> append(name, value) }
                }
            }
            requestContentLength?.let { append(HttpHeaders.ContentLength, it.toString()) }
            append(HttpHeaders.Authorization, "Bearer ${session.accessToken}")
        }
        setBody(
            object : OutgoingContent.ReadChannelContent() {
                override val contentType: ContentType? = requestContentType
                override val contentLength: Long? = requestContentLength

                override fun readFrom() = requestBody
            }
        )
    }.execute { proxiedResponse ->
        val contentLength = proxiedResponse.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        if (contentLength != null && contentLength > maxResponseBytes) {
            call.respond(HttpStatusCode.PayloadTooLarge, "Upstream response exceeds the configured size limit")
            return@execute
        }

        forwardResponseHeaders(proxiedResponse, call, endpoint)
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

/**
 * Forwards a subset of response headers from a proxied HTTP response to the current application call response.
 *
 * @param proxiedResponse The HttpResponse object representing the response from the proxied server.
 * @param call The ApplicationCall representing the current client-server interaction within the application.
 */
private fun forwardResponseHeaders(
    proxiedResponse: HttpResponse,
    call: ApplicationCall,
    endpoint: ProxyEndpoint
) {
    val mediaType = proxiedResponse.headers[HttpHeaders.ContentType]
        ?.substringBefore(';')
        ?.trim()
        ?.lowercase()
    val activeContent = mediaType in ACTIVE_CONTENT_TYPES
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
            !(activeContent && key.equals(HttpHeaders.ContentDisposition, ignoreCase = true))
        ) {
            if (lowerKey == HttpHeaders.Location.lowercase()) {
                values.mapNotNull { sanitizeUpstreamLocation(it, endpoint) }.forEach { safeLocation ->
                    call.response.headers.append(HttpHeaders.Location, safeLocation)
                }
            } else {
                values.forEach { value ->
                    call.response.headers.append(key, value)
                }
            }
        }
    }

    call.response.headers.append("X-Content-Type-Options", "nosniff")
    if (activeContent) {
        call.response.headers.append(HttpHeaders.ContentDisposition, "attachment")
        call.response.headers.append("Content-Security-Policy", "default-src 'none'; sandbox")
    }
}

private fun sanitizeUpstreamLocation(rawLocation: String, endpoint: ProxyEndpoint): String? {
    val candidate = rawLocation.trim()
    if (candidate.isEmpty() || candidate.any(Char::isISOControl)) return null
    if (candidate.startsWith("/") && !candidate.startsWith("//")) {
        return candidate
    }
    val locationUri = runCatching { URI(candidate) }.getOrNull() ?: return null
    val scheme = locationUri.scheme?.lowercase() ?: return null
    if (scheme !in setOf("http", "https")) return null
    if (locationUri.rawUserInfo != null || locationUri.host.isNullOrBlank()) return null

    val endpointUri = runCatching { URI(endpoint.targetUrl) }.getOrNull() ?: return null
    val sameOrigin = endpointUri.scheme.equals(scheme, ignoreCase = true) &&
        endpointUri.host.equals(locationUri.host, ignoreCase = true) &&
        effectivePort(endpointUri.scheme, endpointUri.port) == effectivePort(scheme, locationUri.port)
    if (!sameOrigin) {
        logger.warn("Stripped disallowed upstream Location header for proxy endpoint {}", endpoint.path)
        return null
    }

    val basePath = endpointUri.rawPath.orEmpty().removeSuffix("/")
    val locPath = locationUri.rawPath.orEmpty()
    if (basePath.isNotEmpty() && !locPath.startsWith("$basePath/") && locPath != basePath) {
        return null
    }
    val relativeTail = if (basePath.isEmpty()) locPath else locPath.removePrefix(basePath)
    val bffPrefix = "/" + endpoint.path.trim('/')
    val query = locationUri.rawQuery?.let { "?$it" }.orEmpty()
    val fragment = locationUri.rawFragment?.let { "#$it" }.orEmpty()
    return "$bffPrefix$relativeTail$query$fragment"
}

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
    HttpHeaders.WWWAuthenticate.lowercase(),
    HttpHeaders.Allow.lowercase(),
    HttpHeaders.RetryAfter.lowercase(),
    HttpHeaders.ContentRange.lowercase(),
    HttpHeaders.AcceptRanges.lowercase(),
    HttpHeaders.ETag.lowercase(),
    HttpHeaders.LastModified.lowercase(),
    HttpHeaders.Expires.lowercase(),
    HttpHeaders.ContentDisposition.lowercase(),
    HttpHeaders.Vary.lowercase()
)

private val ACTIVE_CONTENT_TYPES = setOf("text/html", "application/xhtml+xml", "image/svg+xml")
private val SAFE_PROXY_METHODS = setOf("GET", "HEAD", "OPTIONS")

private val PROXY_REQUEST_HEADERS = setOf(
    HttpHeaders.Accept.lowercase(),
    HttpHeaders.AcceptEncoding.lowercase(),
    HttpHeaders.AcceptLanguage.lowercase(),
    HttpHeaders.CacheControl.lowercase(),
    HttpHeaders.ContentEncoding.lowercase(),
    HttpHeaders.ContentLanguage.lowercase(),
    HttpHeaders.ContentType.lowercase(),
    HttpHeaders.IfMatch.lowercase(),
    HttpHeaders.IfModifiedSince.lowercase(),
    HttpHeaders.IfNoneMatch.lowercase(),
    HttpHeaders.IfRange.lowercase(),
    HttpHeaders.IfUnmodifiedSince.lowercase(),
    HttpHeaders.Range.lowercase(),
    HttpHeaders.UserAgent.lowercase()
)
