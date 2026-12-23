package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.domain.model.KbffConfiguration
import com.knowledgespike.feature.kbff.domain.model.KbffSession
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
import org.slf4j.LoggerFactory
import java.io.IOException
import java.net.URI

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.route.KbffProxyRoutes")

fun Route.kbffProxyRoutes(
    configuration: KbffConfiguration,
    httpClient: HttpClient,
    oidcService: OidcService,
) {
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
                logger.debug("Handling proxy request to {}", call.request.uri)
                if (!call.verifyCsrfToken(configuration)) {
                    logger.warn("Proxy request to {} failed: Missing or invalid CSRF header", call.request.uri)
                    call.respondCsrfRejected()
                    return@handle
                }

                val session = call.requireAuthenticatedSession(requireUnexpiredAccessToken = false) ?: return@handle
                call.disableCaching()
                val currentSession = ensureValidSession(call, session, oidcService) ?: return@handle

                val targetUrl = buildTargetUrl(endpoint.targetUrl, call)
                if (targetUrl == null) {
                    call.respond(HttpStatusCode.BadRequest, "Invalid proxy path")
                    return@handle
                }

                val trustedHosts = configuration.proxy.endpoints.mapNotNull {
                    try {
                        URI(it.targetUrl).host
                    } catch (e: Exception) {
                        logger.warn("Failed to parse target URL: {}", it.targetUrl, e)
                        null
                    }
                }.distinct()

                if (!UriUtils.isTrustedInternalTarget(targetUrl.toString(), trustedHosts)) {
                    logger.error("Blocking potentially malicious XXX proxy target: {}", targetUrl)
                    call.respond(HttpStatusCode.Forbidden, "Untrusted proxy target")
                    return@handle
                }

                logger.debug("Proxying {} request to {}", call.request.httpMethod.value, targetUrl)

                val proxiedResponse = try {
                    executeProxyRequest(proxyHttpClient, targetUrl, call, currentSession)
                } catch (exception: IOException) {
                    logger.error(
                        "Proxy request failed for {} {} to {}: {}",
                        call.request.httpMethod.value,
                        call.request.uri,
                        targetUrl,
                        exception.message,
                        exception
                    )
                    call.respond(
                        HttpStatusCode.BadGateway,
                        "Downstream API unavailable while proxying ${call.request.uri}"
                    )
                    return@handle
                }

                forwardResponseHeaders(proxiedResponse, call)

                call.respondBytesWriter(status = proxiedResponse.status) {
                    val channel = proxiedResponse.bodyAsChannel()
                    channel.copyTo(this)
                }
            }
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
    oidcService: OidcService,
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

    logger.info("Access token expired or about to expire, attempting refresh")
    val refreshedSession = try {
        oidcService.refreshTokens(refreshToken, session).fold(
            ifLeft = { error ->
                logger.error("Token refresh failed during proxy request: {}", error.message)
                null
            },
            ifRight = { it }
        )
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (error: Exception) {
        logger.error("Token refresh failed during proxy request", error)
        null
    }
    if (
        refreshedSession == null || refreshedSession.accessToken.isNullOrBlank() ||
        refreshedSession.expiresAt == null || refreshedSession.expiresAt <= now
    ) {
        call.sessions.clear<KbffSession>()
        call.respondUnauthorized()
        return null
    }

    val activeSession = refreshedSession.copy(lastAccessedAt = now)
    call.sessions.set(activeSession)
    return activeSession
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
 * Executes a proxy request by forwarding the incoming `ApplicationCall` to the specified target URL,
 * transferring headers, body, and method while adding an authorization header using the given session's access token.
 *
 * @param proxyHttpClient The isolated `HttpClient` used to prepare and execute the request.
 * @param targetUrl The `Url` to which the incoming request should be proxied.
 * @param call The incoming `ApplicationCall` that contains the headers, method, and body to forward.
 * @param session The `KbffSession` containing the access token used for authorization.
 * @return The `HttpResponse` returned by the proxied request.
 */
private suspend fun executeProxyRequest(
    proxyHttpClient: HttpClient,
    targetUrl: Url,
    call: ApplicationCall,
    session: KbffSession,
): HttpResponse {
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

    return proxyHttpClient.prepareRequest {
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
    }.execute()
}

/**
 * Forwards a subset of response headers from a proxied HTTP response to the current application call response.
 *
 * @param proxiedResponse The HttpResponse object representing the response from the proxied server.
 * @param call The ApplicationCall representing the current client-server interaction within the application.
 */
private fun forwardResponseHeaders(proxiedResponse: HttpResponse, call: ApplicationCall) {
    proxiedResponse.headers.forEach { key, values ->
        if (FORWARDED_RESPONSE_HEADERS.contains(key.lowercase())) {
            values.forEach { value ->
                call.response.headers.append(key, value)
            }
        }
    }
}

private fun ApplicationCall.disableCaching() {
    response.headers.append(HttpHeaders.CacheControl, "no-store")
}

private val FORWARDED_RESPONSE_HEADERS = setOf(
    HttpHeaders.ContentType.lowercase(),
    HttpHeaders.ContentEncoding.lowercase(),
    HttpHeaders.ETag.lowercase(),
    HttpHeaders.LastModified.lowercase(),
    HttpHeaders.Expires.lowercase(),
    HttpHeaders.ContentDisposition.lowercase(),
    HttpHeaders.Vary.lowercase()
)

private val PROXY_REQUEST_HEADERS = setOf(
    HttpHeaders.Accept.lowercase(),
    HttpHeaders.AcceptCharset.lowercase(),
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
