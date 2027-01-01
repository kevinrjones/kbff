package com.knowledgespike.feature.kbff.presentation.route

import com.knowledgespike.feature.kbff.data.repository.InMemoryKbffSessionStorage
import com.knowledgespike.feature.kbff.data.repository.SessionCapacityExceededException
import com.knowledgespike.feature.kbff.domain.model.*
import com.knowledgespike.feature.kbff.domain.repository.KbffClaimedSessionSnapshot
import com.knowledgespike.feature.kbff.domain.repository.KbffLoginCoordinator
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSessionStorage
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import com.knowledgespike.feature.kbff.domain.service.OidcService
import com.knowledgespike.feature.kbff.domain.service.mergeSignedAndUserInfoClaims
import com.knowledgespike.feature.kbff.domain.util.constantTimeEquals
import com.knowledgespike.feature.kbff.presentation.auth.verifyCsrfToken
import com.knowledgespike.feature.kbff.presentation.auth.installKbffCsrfProtection
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.plugins.origin
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.sessions.*
import io.ktor.utils.io.InternalAPI
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.CancellationException
import io.ktor.util.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.slf4j.LoggerFactory
import java.net.Inet6Address
import java.net.InetAddress

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.presentation.route.KbffAuthRoutes")
private const val LOGIN_TRANSACTION_PREFIX = "kbff-login-transaction-"
private const val LOGIN_BINDING_COOKIE = "KBFF_LOGIN_BINDING"
private const val BROWSER_GENERATION_COOKIE = "KBFF_BROWSER_GENERATION"
internal const val LOGIN_TRANSACTION_TTL_MILLIS = 5 * 60 * 1000L
internal const val MAX_PARENT_SESSION_ID_LENGTH = 128
internal const val MAX_LOGIN_CLIENT_KEY_LENGTH = 128
private const val DEFAULT_MAX_LOGIN_TRANSACTIONS = 1_000
private const val DEFAULT_MAX_LOGIN_TRANSACTIONS_PER_CLIENT = 50
private const val DEFAULT_MAX_PENDING_BINDINGS_PER_BROWSER = 10
private const val DEFAULT_MAX_BROWSER_GENERATIONS = 10_000
private const val DEFAULT_MAX_LOGIN_CLIENTS = 10_000
private const val DEFAULT_LOGIN_STARTS_PER_WINDOW = 10
private const val LOGIN_ADMISSION_WINDOW_MILLIS = 60_000L
internal val KbffLoginBindingCoordinatorKey = AttributeKey<KbffLoginCoordinator>("KbffLoginBindingCoordinator")

private class LoginCoordinatorCapacityException : IllegalStateException("Login revocation capacity is unavailable")

internal data class LoginBindingRegistration(
    val accepted: Boolean,
    val evictedTransactionKey: String? = null
)

internal fun normalizeLoginClientKey(clientKey: String): String {
    val boundedClientKey = clientKey.trim().ifEmpty { "unknown" }.take(MAX_LOGIN_CLIENT_KEY_LENGTH)
    val address = boundedClientKey.substringBefore('%')
    if (':' !in address) return boundedClientKey
    val ipv6Address = runCatching { InetAddress.getByName(address) as? Inet6Address }.getOrNull() ?: return boundedClientKey
    val prefix = ipv6Address.address.copyOf().apply { fill(0, 8, size) }
    return "${InetAddress.getByAddress(prefix).hostAddress.substringBefore('%')}/64"
}

internal class LoginAdmissionController(
    private val maxRequests: Int = DEFAULT_LOGIN_STARTS_PER_WINDOW,
    private val windowMillis: Long = LOGIN_ADMISSION_WINDOW_MILLIS,
    private val maxClients: Int = DEFAULT_MAX_LOGIN_CLIENTS,
    private val clockMillis: () -> Long = System::currentTimeMillis
) {
    private data class ClientWindow(val startedAt: Long, var count: Int)
    private val requests = LinkedHashMap<String, ClientWindow>(16, 0.75f, true)

    init {
        require(maxRequests > 0) { "maxRequests must be positive" }
        require(windowMillis > 0) { "windowMillis must be positive" }
        require(maxClients > 0) { "maxClients must be positive" }
    }

    fun allow(client: String): Boolean = synchronized(requests) {
        val boundedClient = normalizeLoginClientKey(client)
        val now = clockMillis()
        val iterator = requests.entries.iterator()
        while (iterator.hasNext()) {
            val startedAt = iterator.next().value.startedAt
            if (now >= startedAt && now - startedAt >= windowMillis) iterator.remove()
        }
        if (boundedClient !in requests && requests.size >= maxClients) {
            requests.keys.firstOrNull()?.let { leastRecentlyUsed ->
                requests.remove(leastRecentlyUsed)
                logger.warn("Login admission client-key capacity reached; evicting the least-recently-used key")
            }
        }
        val window = requests.getOrPut(boundedClient) { ClientWindow(now, 0) }
        if (window.count >= maxRequests) return@synchronized false
        window.count += 1
        true
    }

    internal fun trackedKeyLengths(): List<Int> = synchronized(requests) {
        requests.keys.map { it.length }
    }
}

internal class LoginBindingCoordinator(
    private val clockMillis: () -> Long = System::currentTimeMillis,
    private val maxBrowserGenerations: Int = DEFAULT_MAX_BROWSER_GENERATIONS,
    private val maxPendingBindingsPerBrowser: Int = DEFAULT_MAX_PENDING_BINDINGS_PER_BROWSER,
    private val maxPendingTransactions: Int = DEFAULT_MAX_LOGIN_TRANSACTIONS,
    private val maxPendingTransactionsPerClient: Int = DEFAULT_MAX_LOGIN_TRANSACTIONS_PER_CLIENT,
    private val loginTransactionTtlMillis: Long = LOGIN_TRANSACTION_TTL_MILLIS
) : KbffLoginCoordinator {
    override val supportsDistributedCoordination: Boolean = false
    private class BrowserEntry(
        val mutex: Mutex = Mutex(),
        var revoked: Boolean = false,
        var users: Int = 0,
        var expiresAt: Long = 0,
        val sessionIds: MutableSet<String> = mutableSetOf()
    )

    private class ParentEntry(
        var revoked: Boolean = false,
        var expiresAt: Long = 0,
        val browsers: MutableSet<BrowserEntry> = mutableSetOf()
    )

    private class BindingEntry(
        val browser: BrowserEntry,
        val expiresAt: Long,
        val clientKey: String,
        val transactionKey: String?,
        var users: Int = 0
    )

    private data class PendingRegistration(
        val browserId: String,
        val entry: BrowserEntry,
        val createdBrowser: Boolean,
        val previousBrowserExpiresAt: Long,
        val parentSessionId: String?,
        val createdParent: Boolean,
        val addedBrowserToParent: Boolean,
        val previousParentExpiresAt: Long
    )

    private val bindings = HashMap<String, BindingEntry>()
    private val pendingRegistrations = HashMap<String, PendingRegistration>()
    private val browsers = HashMap<String, BrowserEntry>()
    private val parents = HashMap<String, ParentEntry>()

    init {
        require(maxBrowserGenerations > 0) { "maxBrowserGenerations must be positive" }
        require(maxPendingBindingsPerBrowser > 0) { "maxPendingBindingsPerBrowser must be positive" }
        require(maxPendingTransactions > 0) { "maxPendingTransactions must be positive" }
        require(maxPendingTransactionsPerClient > 0) { "maxPendingTransactionsPerClient must be positive" }
        require(loginTransactionTtlMillis > 0) { "loginTransactionTtlMillis must be positive" }
        require(loginTransactionTtlMillis <= Long.MAX_VALUE - KbffSession.ABSOLUTE_TIMEOUT_MILLIS) {
            "loginTransactionTtlMillis is too large"
        }
    }

    fun register(bindingId: String): Boolean = register(bindingId, bindingId)

    override fun register(bindingId: String, browserId: String, parentSessionId: String?): Boolean =
        registerWithFairReplacement(bindingId, browserId, parentSessionId, browserId, null).accepted

    internal fun registerWithFairReplacement(
        bindingId: String,
        browserId: String,
        parentSessionId: String?,
        clientKey: String,
        transactionKey: String?
    ): LoginBindingRegistration = synchronized(bindings) {
        pruneExpired()
        if (bindingId in bindings) return@synchronized LoginBindingRegistration(false)
        val normalizedClientKey = normalizeLoginClientKey(clientKey)
        val clientBindings = bindings.values.count { it.clientKey == normalizedClientKey }
        if (clientBindings >= maxPendingTransactionsPerClient) return@synchronized LoginBindingRegistration(false)
        val validParentId = parentSessionId?.takeIf { it.isNotBlank() && it.length <= MAX_PARENT_SESSION_ID_LENGTH }
        if (parentSessionId != null && validParentId == null) return@synchronized LoginBindingRegistration(false)
        val existingBrowser = browsers[browserId]
        if (existingBrowser?.revoked == true) return@synchronized LoginBindingRegistration(false)
        if (existingBrowser != null && bindings.values.count { it.browser === existingBrowser } >= maxPendingBindingsPerBrowser) {
            return@synchronized LoginBindingRegistration(false)
        }
        val existingParent = validParentId?.let(parents::get)
        if (existingParent?.revoked == true) return@synchronized LoginBindingRegistration(false)
        if (validParentId != null && existingParent == null && parents.size >= maxBrowserGenerations) {
            return@synchronized LoginBindingRegistration(false)
        }
        if (existingBrowser == null && browsers.size >= maxBrowserGenerations) {
            return@synchronized LoginBindingRegistration(false)
        }

        val evictedTransactionKey = if (bindings.size >= maxPendingTransactions) {
            val clientCounts = bindings.values.groupingBy { it.clientKey }.eachCount()
            val maximumEvictableLoad = bindings.entries.asSequence()
                .filter { (_, entry) ->
                    entry.users == 0 && entry.browser !== existingBrowser &&
                        (clientCounts[entry.clientKey] ?: 0) > clientBindings
                }
                .maxOfOrNull { (_, entry) -> clientCounts[entry.clientKey] ?: 0 }
                ?: return@synchronized LoginBindingRegistration(false)
            val candidate = bindings.entries.asSequence()
                .filter { (_, entry) ->
                    entry.users == 0 && entry.browser !== existingBrowser &&
                        (clientCounts[entry.clientKey] ?: 0) == maximumEvictableLoad
                }
                .minByOrNull { (_, entry) -> entry.expiresAt }
                ?: return@synchronized LoginBindingRegistration(false)
            val evictedKey = candidate.value.transactionKey
            rollback(candidate.key)
            logger.warn("Login transaction capacity reached; replacing an older pending transaction")
            evictedKey
        } else {
            null
        }

        val createdBrowser = existingBrowser == null
        val previousBrowserExpiresAt = existingBrowser?.expiresAt ?: 0L
        val entry = existingBrowser ?: run {
            BrowserEntry().also { browsers[browserId] = it }
        }
        val now = clockMillis()
        entry.expiresAt = maxOf(entry.expiresAt, now + loginTransactionTtlMillis)

        var createdParent = false
        var addedBrowserToParent = false
        val previousParentExpiresAt = existingParent?.expiresAt ?: 0L
        if (validParentId != null) {
            val parent = existingParent ?: ParentEntry().also {
                parents[validParentId] = it
                createdParent = true
            }
            addedBrowserToParent = parent.browsers.add(entry)
            parent.expiresAt = maxOf(parent.expiresAt, now + KbffSession.ABSOLUTE_TIMEOUT_MILLIS + loginTransactionTtlMillis)
        }
        bindings[bindingId] = BindingEntry(entry, now + loginTransactionTtlMillis, normalizedClientKey, transactionKey)
        pendingRegistrations[bindingId] = PendingRegistration(
            browserId = browserId,
            entry = entry,
            createdBrowser = createdBrowser,
            previousBrowserExpiresAt = previousBrowserExpiresAt,
            parentSessionId = validParentId,
            createdParent = createdParent,
            addedBrowserToParent = addedBrowserToParent,
            previousParentExpiresAt = previousParentExpiresAt
        )
        LoginBindingRegistration(true, evictedTransactionKey)
    }

    override fun rollback(bindingId: String): Unit = synchronized(bindings) {
        val removedBinding = bindings.remove(bindingId)
        val pending = pendingRegistrations.remove(bindingId) ?: return@synchronized
        val entry = removedBinding?.browser ?: pending.entry
        val stillBound = bindings.values.any { it.browser === entry }

        val parentId = pending.parentSessionId
        if (parentId != null) {
            val parent = parents[parentId]
            if (parent != null && !parent.revoked) {
                val otherBindingSharesLink = pendingRegistrations.values.any {
                    it.parentSessionId == parentId && it.entry === entry
                }
                if (pending.addedBrowserToParent && !otherBindingSharesLink) {
                    parent.browsers.remove(entry)
                }
                if (pending.createdParent && parent.browsers.isEmpty()) {
                    parents.remove(parentId)
                } else if (!otherBindingSharesLink && pending.previousParentExpiresAt > 0L) {
                    parent.expiresAt = pending.previousParentExpiresAt
                }
            }
        }

        if (!entry.revoked && entry.users == 0 && entry.sessionIds.isEmpty() && !stillBound) {
            if (pending.createdBrowser && browsers[pending.browserId] === entry) {
                browsers.remove(pending.browserId)
            } else if (pending.previousBrowserExpiresAt > 0L) {
                entry.expiresAt = pending.previousBrowserExpiresAt
            }
        }
    }

    internal fun trackedCounts(): Triple<Int, Int, Int> = synchronized(bindings) {
        pruneExpired()
        Triple(bindings.size, browsers.size, parents.size)
    }

    override fun isTrackedActive(browserId: String): Boolean = synchronized(bindings) {
        pruneExpired()
        val entry = browsers[browserId] ?: return@synchronized false
        !entry.revoked
    }

    fun isRevoked(browserId: String): Boolean = synchronized(bindings) {
        pruneExpired()
        browsers[browserId]?.revoked == true
    }

    override fun remove(bindingId: String): Unit = synchronized(bindings) {
        bindings.remove(bindingId)
        pendingRegistrations.remove(bindingId)
    }

    override suspend fun revoke(bindingId: String): Set<String> {
        val (binding, entry) = synchronized(bindings) {
            pruneExpired()
            bindings[bindingId]?.also { binding ->
                binding.users += 1
                binding.browser.users += 1
            }?.let { it to it.browser }
        } ?: return emptySet()
        return try {
            revokeEntry(entry)
        } finally {
            synchronized(bindings) { binding.users -= 1 }
        }
    }

    override suspend fun revokeBrowser(browserId: String): Set<String> {
        val entry = synchronized(bindings) {
            pruneExpired()
            browsers[browserId]?.also { it.users += 1 }
        } ?: return emptySet()
        return revokeEntry(entry)
    }

    override suspend fun revokeParent(sessionId: String): Set<String> {
        val entries = synchronized(bindings) {
            pruneExpired()
            if (sessionId.isBlank() || sessionId.length > MAX_PARENT_SESSION_ID_LENGTH) return@synchronized emptyList()
            val parent = parents[sessionId] ?: run {
                if (parents.size >= maxBrowserGenerations) throw LoginCoordinatorCapacityException()
                ParentEntry().also { parents[sessionId] = it }
            }
            parent.revoked = true
            parent.expiresAt = maxOf(
                parent.expiresAt,
                clockMillis() + KbffSession.ABSOLUTE_TIMEOUT_MILLIS + loginTransactionTtlMillis
            )
            parent.browsers.toList().onEach { it.revoked = true }
        }
        return entries.flatMap {
            synchronized(bindings) { it.users += 1 }
            revokeEntry(it)
        }.toSet()
    }

    private suspend fun revokeEntry(entry: BrowserEntry): Set<String> {
        return try {
            entry.mutex.withLock {
                synchronized(bindings) {
                    entry.revoked = true
                    entry.expiresAt = clockMillis() + KbffSession.ABSOLUTE_TIMEOUT_MILLIS + loginTransactionTtlMillis
                }
                entry.sessionIds.toSet()
            }
        } finally {
            synchronized(bindings) { entry.users -= 1 }
        }
    }

    override suspend fun commit(bindingId: String, sessionId: String, action: suspend () -> Unit): Boolean {
        val (binding, entry) = synchronized(bindings) {
            bindings[bindingId]?.also {
                it.users += 1
                it.browser.users += 1
            }?.let { it to it.browser }
        } ?: return false
        return try {
            entry.mutex.withLock {
                val revoked = synchronized(bindings) { entry.revoked }
                if (revoked) {
                    false
                } else {
                    entry.sessionIds += sessionId
                    synchronized(bindings) {
                        entry.expiresAt = clockMillis() + KbffSession.ABSOLUTE_TIMEOUT_MILLIS + loginTransactionTtlMillis
                    }
                    try {
                        action()
                        true
                    } finally {
                        synchronized(bindings) {
                            if (bindings[bindingId] === binding) bindings.remove(bindingId)
                            pendingRegistrations.remove(bindingId)
                        }
                    }
                }
            }
        } finally {
            synchronized(bindings) {
                binding.users -= 1
                entry.users -= 1
            }
        }
    }

    private fun pruneExpired() {
        val now = clockMillis()
        bindings.entries.removeIf { (key, entry) ->
            val expired = entry.users == 0 && entry.expiresAt <= now
            if (expired) pendingRegistrations.remove(key)
            expired
        }
        browsers.entries.removeIf { (_, entry) -> entry.users == 0 && entry.expiresAt <= now }
        parents.entries.removeIf { (_, entry) -> entry.expiresAt <= now }
        parents.values.forEach { parent -> parent.browsers.removeIf { it.users == 0 && it.expiresAt <= now } }
    }
}

internal fun validateLoginCoordinator(
    configuration: KbffConfiguration,
    coordinator: KbffLoginCoordinator,
    allowSingleInstanceProduction: Boolean = false,
    sessionStorage: KbffSessionStorage? = null,
    loginTransactionStorage: KbffSessionStorage? = null
) {
    if (!configuration.isProduction || coordinator.supportsDistributedCoordination) return
    if (!allowSingleInstanceProduction) {
        throw IllegalStateException(
            "Production mode requires a shared, linearizable login coordinator"
        )
    }
    if (coordinator !is LoginBindingCoordinator) {
        throw IllegalStateException("Single-instance production requires the KBFF in-memory login coordinator")
    }
    val inMemorySessionStorage = sessionStorage as? InMemoryKbffSessionStorage
        ?: throw IllegalStateException("Single-instance production requires InMemoryKbffSessionStorage")
    if (!inMemorySessionStorage.isRevocationTrackingEnabled) {
        throw IllegalStateException("Single-instance production requires session revocation tracking")
    }
    if (loginTransactionStorage !is InMemoryKbffSessionStorage) {
        throw IllegalStateException("Single-instance production requires in-memory login transaction storage")
    }
    logger.warn(
        "Single-instance production mode is enabled. Run exactly one application instance; " +
            "sessions and pending logins are process-local and are lost on restart."
    )
}

internal fun validateExplicitProductionLoginInputs(
    configuration: KbffConfiguration,
    hasLoginTransactionStorage: Boolean,
    hasLoginClientKeyResolver: Boolean
) {
    if (!configuration.isProduction) return
    check(hasLoginTransactionStorage) {
        "Production mode requires explicit login transaction storage"
    }
    check(hasLoginClientKeyResolver) {
        "Production mode requires an explicit login client key resolver"
    }
}

@Serializable
private data class StoredLoginTransaction(
    val bindingId: String,
    val browserId: String,
    val session: KbffSession
)

fun Route.kbffAuthRoutes(
    oidcService: OidcService,
    configuration: KbffConfiguration,
    loginPath: String = "/bff/login",
    callbackPath: String = "/signin-oidc",
    logoutPath: String = "/bff/logout",
    sessionStorage: KbffSessionStorage? = null,
    loginTransactionStorage: KbffSessionStorage? = null,
    loginClientKeyResolver: ((ApplicationCall) -> String)? = null,
    maxLoginStartsPerWindow: Int = DEFAULT_LOGIN_STARTS_PER_WINDOW,
    maxLoginClients: Int = DEFAULT_MAX_LOGIN_CLIENTS,
    loginCoordinator: KbffLoginCoordinator? = null,
    allowSingleInstanceProduction: Boolean = false,
    maxLoginTransactions: Int = DEFAULT_MAX_LOGIN_TRANSACTIONS,
    maxLoginTransactionsPerClient: Int = DEFAULT_MAX_LOGIN_TRANSACTIONS_PER_CLIENT,
    loginTransactionTtlMillis: Long = LOGIN_TRANSACTION_TTL_MILLIS
) {
    val config = configuration.snapshot().apply { validate() }
    validateExplicitProductionLoginInputs(
        config,
        hasLoginTransactionStorage = loginTransactionStorage != null,
        hasLoginClientKeyResolver = loginClientKeyResolver != null
    )
    val effectiveLoginTransactionStorage = loginTransactionStorage ?: InMemoryKbffSessionStorage(
        maxSessions = maxLoginTransactions,
        idleTimeoutMillis = loginTransactionTtlMillis,
        absoluteTimeoutMillis = loginTransactionTtlMillis,
        trackRevokedSessionIds = false
    )
    val loginBindingCoordinator = loginCoordinator ?: LoginBindingCoordinator(
        maxPendingTransactions = maxLoginTransactions,
        maxPendingTransactionsPerClient = maxLoginTransactionsPerClient,
        loginTransactionTtlMillis = loginTransactionTtlMillis
    )
    val effectiveLoginClientKeyResolver = loginClientKeyResolver ?: { call -> call.request.origin.remoteHost }
    val loginAdmission = LoginAdmissionController(
        maxRequests = maxLoginStartsPerWindow,
        maxClients = maxLoginClients
    )
    validateKbffSessionConfiguration(application, config, sessionStorage, requireExplicitSessionStorage = true)
    validateLoginCoordinator(
        config,
        loginBindingCoordinator,
        allowSingleInstanceProduction,
        sessionStorage,
        effectiveLoginTransactionStorage
    )
    application.attributes.put(KbffLoginBindingCoordinatorKey, loginBindingCoordinator)
    application.installKbffRefreshSessionBridge()
    application.attributes.put(KbffOidcServiceKey, oidcService)
    val refreshCoordinator = application.attributes.computeIfAbsent(KbffRefreshCoordinatorKey) {
        SessionRefreshCoordinator()
    }
    application.installKbffCsrfProtection(config)
    application.monitor.subscribe(ApplicationStopped) {
        oidcService.close()
    }

    route(loginPath) {
        get {
            call.disableAuthCaching()
            val clientKey = normalizeLoginClientKey(effectiveLoginClientKeyResolver(call))
            if (!loginAdmission.allow(clientKey)) {
                call.response.headers.append(HttpHeaders.RetryAfter, (LOGIN_ADMISSION_WINDOW_MILLIS / 1_000).toString())
                call.respond(HttpStatusCode.TooManyRequests, KbffErrorResponse("rate_limited", "Too many login requests"))
                return@get
            }
            if (sessionStorage == null || !call.hasServerSideKbffSessionProvider()) {
                logger.error("Refusing login because server-side KBFF session storage is not configured")
                call.respondSessionConfigurationError()
                return@get
            }

            val disallowedReturnPaths = listOf(loginPath, logoutPath)
            val requestedReturnUrl = call.parameters["returnUrl"]
            if (isUnsafeReturnUrl(requestedReturnUrl, callbackPath, disallowedReturnPaths)) {
                logger.warn("Rejected unsafe returnUrl during login")
            }
            val returnUrl = normalizeReturnUrl(
                returnUrl = requestedReturnUrl,
                callbackPath = callbackPath,
                disallowedPaths = disallowedReturnPaths
            )
            logger.debug("Handling login request")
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
            val cookieName = loginBindingCookieName(config)
            val browserCookieName = browserGenerationCookieName(config)
            val existingBrowserId = call.cookieValues(browserCookieName).singleOrNull()
                ?.takeIf(::isValidLoginBindingId)
                ?.takeIf(loginBindingCoordinator::isTrackedActive)
            val browserId = existingBrowserId ?: generateSecureToken()
            val bindingId = oidcService.generateState()
            val rawParentSessionId = call.kbffSessionTransportId()
                ?.takeIf { it.isNotBlank() && it.length <= MAX_PARENT_SESSION_ID_LENGTH }
            val parentSessionId = rawParentSessionId?.takeIf { candidateId ->
                sessionStorage.readSession(candidateId).isRight() ||
                    (sessionStorage as? KbffRefreshSessionStorage)?.readClaimedSessionSnapshot(candidateId) != null
            }
            val transactionKey = loginTransactionKey(state)
            val registration = if (loginBindingCoordinator is LoginBindingCoordinator) {
                loginBindingCoordinator.registerWithFairReplacement(
                    bindingId,
                    browserId,
                    parentSessionId,
                    clientKey,
                    transactionKey
                )
            } else {
                LoginBindingRegistration(loginBindingCoordinator.register(bindingId, browserId, parentSessionId))
            }
            if (!registration.accepted) {
                logger.warn("Login transaction capacity is exhausted")
                call.respond(
                    HttpStatusCode.ServiceUnavailable,
                    KbffErrorResponse("service_unavailable", "Service temporarily unavailable")
                )
                return@get
            }
            try {
                registration.evictedTransactionKey?.let { effectiveLoginTransactionStorage.invalidate(it) }
            } catch (cancelled: CancellationException) {
                loginBindingCoordinator.rollback(bindingId)
                throw cancelled
            } catch (exception: Exception) {
                loginBindingCoordinator.rollback(bindingId)
                logger.warn("Could not invalidate a displaced pending login transaction", exception)
                call.respond(
                    HttpStatusCode.ServiceUnavailable,
                    KbffErrorResponse("service_unavailable", "Service temporarily unavailable")
                )
                return@get
            }
            try {
                effectiveLoginTransactionStorage.write(
                    transactionKey,
                    Json.encodeToString(StoredLoginTransaction(bindingId, browserId, initialSession))
                )
            } catch (_: SessionCapacityExceededException) {
                loginBindingCoordinator.rollback(bindingId)
                logger.warn("Login transaction storage capacity exhausted")
                call.respond(
                    HttpStatusCode.ServiceUnavailable,
                    KbffErrorResponse("service_unavailable", "Service temporarily unavailable")
                )
                return@get
            } catch (_: IllegalArgumentException) {
                loginBindingCoordinator.rollback(bindingId)
                logger.warn("Login transaction exceeded storage constraints")
                call.respond(
                    HttpStatusCode.ServiceUnavailable,
                    KbffErrorResponse("service_unavailable", "Service temporarily unavailable")
                )
                return@get
            }

            val authUrl =
                when (val authorizationResult = oidcService.getAuthorizationUrl(state, nonce, codeChallenge)) {
                    is arrow.core.Either.Left -> {
                        effectiveLoginTransactionStorage.invalidate(transactionKey)
                        loginBindingCoordinator.rollback(bindingId)
                        call.respondOidcError(authorizationResult.value)
                        return@get
                    }

                    is arrow.core.Either.Right -> authorizationResult.value
                }
            call.setLoginBindingCookie(cookieName, bindingId, config, loginTransactionTtlMillis)
            call.setBrowserGenerationCookie(
                browserCookieName,
                browserId,
                config,
                KbffSession.ABSOLUTE_TIMEOUT_MILLIS + loginTransactionTtlMillis
            )
            call.respondRedirect(authUrl)
        }
    }

    route(callbackPath) {
        get {
            call.disableAuthCaching()
            if (CALLBACK_SINGLE_VALUE_PARAMS.any { name -> (call.parameters.getAll(name)?.size ?: 0) > 1 }) {
                call.respondInvalidLoginTransaction()
                return@get
            }
            val code = call.parameters["code"]
            val state = call.parameters["state"]
            val hasErrorParam = call.parameters.contains("error")
            val receivedIssuer = call.parameters["iss"]
            logger.debug("Handling OIDC callback request")

            val cookieName = loginBindingCookieName(config)
            val browserCookieName = browserGenerationCookieName(config)
            val bindingIds = call.cookieValues(cookieName)
            val bindingId = bindingIds.singleOrNull()?.takeIf(::isValidLoginBindingId)
            val browserId = call.cookieValues(browserCookieName).singleOrNull()?.takeIf(::isValidLoginBindingId)

            if (hasErrorParam) {
                if (!state.isNullOrBlank() && bindingId != null && browserId != null) {
                    val errKey = loginTransactionKey(state)
                    val errTxJson = effectiveLoginTransactionStorage.readSession(errKey).getOrNull()
                    val errTx = errTxJson?.let { runCatching { Json.decodeFromString<StoredLoginTransaction>(it) }.getOrNull() }
                    if (
                        errTx != null &&
                        constantTimeEquals(errTx.bindingId, bindingId) &&
                        constantTimeEquals(errTx.browserId, browserId) &&
                        constantTimeEquals(errTx.session.state, state)
                    ) {
                        effectiveLoginTransactionStorage.consume(errKey)
                        loginBindingCoordinator.remove(bindingId)
                        call.clearLoginBindingCookie(cookieName, config)
                    }
                }
                call.respondInvalidLoginTransaction()
                return@get
            }

            if (code.isNullOrBlank() || state.isNullOrBlank()) {
                call.respondInvalidLoginTransaction()
                return@get
            }

            val configuredStorage = sessionStorage
            if (configuredStorage == null) {
                call.respondSessionConfigurationError()
                return@get
            }

            if (bindingId == null || browserId == null) {
                call.respondInvalidLoginTransaction()
                return@get
            }

            val transactionKey = loginTransactionKey(state)
            val transactionJson = when (val result = effectiveLoginTransactionStorage.readSession(transactionKey)) {
                is arrow.core.Either.Left -> {
                    call.respondInvalidLoginTransaction()
                    return@get
                }

                is arrow.core.Either.Right -> result.value
            }
            val loginTransaction = runCatching {
                Json.decodeFromString<StoredLoginTransaction>(transactionJson)
            }.getOrNull()
            if (loginTransaction == null) {
                call.respondInvalidLoginTransaction()
                return@get
            }
            val loginSession = loginTransaction.session
            if (
                !constantTimeEquals(loginTransaction.bindingId, bindingId) ||
                !constantTimeEquals(loginTransaction.browserId, browserId) ||
                !constantTimeEquals(loginSession.state, state) || loginSession.nonce.isNullOrBlank() ||
                loginSession.codeVerifier.isNullOrBlank() || loginSession.isExpired()
            ) {
                call.respondInvalidLoginTransaction()
                return@get
            }

            val existingSession = call.sessions.get<KbffSession>()
            val transportSessionId = if (existingSession != null) call.resolveKbffTransportSessionId() else null
            var claimedPriorContext: LogoutSessionContext? = null
            if (existingSession != null) {
                if (transportSessionId.isNullOrBlank()) {
                    call.respondSessionConfigurationError()
                    return@get
                }
                when (configuredStorage.readSession(transportSessionId)) {
                    is arrow.core.Either.Left -> {
                        call.respondSessionConfigurationError()
                        return@get
                    }

                    is arrow.core.Either.Right -> Unit
                }
            } else {
                val logoutCtx = call.resolveLogoutSessionContext(configuredStorage)
                if (logoutCtx?.claimedSnapshot != null && logoutCtx.transportId != null) {
                    claimedPriorContext = logoutCtx
                }
            }

            val consumedTransaction = when (val result = effectiveLoginTransactionStorage.consume(transactionKey)) {
                is arrow.core.Either.Left -> {
                    call.respondInvalidLoginTransaction()
                    return@get
                }

                is arrow.core.Either.Right -> result.value
            }
            if (!constantTimeEquals(consumedTransaction, transactionJson)) {
                loginBindingCoordinator.remove(bindingId)
                call.respondInvalidLoginTransaction()
                return@get
            }

            var committed = false
            try {
                when (val issuerValidation = oidcService.validateCallbackIssuer(receivedIssuer)) {
                    is arrow.core.Either.Left -> {
                        logger.warn("OIDC callback issuer validation failed")
                        call.respondOidcError(issuerValidation.value)
                        return@get
                    }

                    is arrow.core.Either.Right -> Unit
                }

                val codeVerifier = loginSession.codeVerifier
                val updatedSession = when (
                    val tokenResult = oidcService.exchangeCodeForTokens(code, codeVerifier, loginSession)
                ) {
                    is arrow.core.Either.Left -> {
                        logger.error("OIDC token exchange failed")
                        call.respondOidcError(tokenResult.value)
                        return@get
                    }

                    is arrow.core.Either.Right -> tokenResult.value
                }

                val accessToken = updatedSession.accessToken
                val tokenExpiresAt = updatedSession.expiresAt
                val callbackNow = System.currentTimeMillis()
                if (accessToken.isNullOrBlank() || tokenExpiresAt == null || tokenExpiresAt <= callbackNow) {
                    logger.warn("OIDC token exchange returned a missing/blank access token or invalid expiry")
                    call.respondOidcError(InvalidTokenResponseError("Token response did not contain a valid access token"))
                    return@get
                }

                val expectedSubject = updatedSession.claims.singleOrNull { it.type == "sub" }?.value
                if (expectedSubject.isNullOrBlank()) {
                    call.respondOidcError(ValidationError("Validated ID token did not contain a subject"))
                    return@get
                }
                val userInfoClaims = when (
                    val userInfoResult = oidcService.getUserInfoClaims(accessToken, expectedSubject)
                ) {
                    is arrow.core.Either.Left -> {
                        call.respondOidcError(userInfoResult.value)
                        return@get
                    }

                    is arrow.core.Either.Right -> userInfoResult.value
                }
                val finalSession = updatedSession.copy(
                    userInfoClaims = userInfoClaims,
                    csrfToken = oidcService.generateState(),
                    createdAt = loginSession.createdAt,
                    lastAccessedAt = callbackNow,
                    codeVerifier = null,
                    state = null,
                    returnUrl = null
                )

                val redirectUrl = normalizeReturnUrl(
                    returnUrl = loginSession.returnUrl,
                    callbackPath = callbackPath,
                    disallowedPaths = listOf(loginPath, logoutPath)
                )
                logger.info("Successfully authenticated user")
                val rotatedTransportId = generateSecureToken()
                committed = loginBindingCoordinator.commit(bindingId, rotatedTransportId) {
                    val refreshCoordinator = call.application.attributes.getOrNull(KbffRefreshCoordinatorKey)
                    when {
                        transportSessionId != null -> {
                            configuredStorage.invalidate(transportSessionId)
                            refreshCoordinator?.invalidate(transportSessionId)
                        }
                        claimedPriorContext?.claimedSnapshot != null && claimedPriorContext.transportId != null -> {
                            val invalidatedClaim = (configuredStorage as? KbffRefreshSessionStorage)?.invalidateClaimedSession(
                                claimedPriorContext.transportId,
                                claimedPriorContext.claimedSnapshot
                            ) == true
                            if (!invalidatedClaim) {
                                configuredStorage.invalidate(claimedPriorContext.transportId)
                            }
                            refreshCoordinator?.invalidate(claimedPriorContext.transportId)
                        }
                    }
                    call.persistKbffSessionDirectly(rotatedTransportId, finalSession)
                    call.clearLoginBindingCookie(cookieName, config)
                    call.respondRedirect(redirectUrl)
                }
                if (!committed) call.respondInvalidLoginTransaction()
            } finally {
                if (!committed) {
                    loginBindingCoordinator.remove(bindingId)
                }
            }
        }
    }

    route(logoutPath) {
        post {
            logger.debug("Handling logout request")
            call.disableAuthCaching()
            val logoutContext = call.resolveLogoutSessionContext(sessionStorage)
            if (logoutContext == null) {
                logger.warn("Logout failed: server-side session provider configuration is unavailable")
                call.respondSessionConfigurationError()
                return@post
            }
            val session = logoutContext.session
            val csrfValid = if (session != null) {
                call.verifyCsrfToken(config.security, session)
            } else {
                !config.security.enableCsrf || call.isSameOriginExpiredSessionLogout(config.security)
            }
            if (!csrfValid) {
                logger.warn("Logout failed: Missing or invalid CSRF header")
                call.respond(HttpStatusCode.Forbidden, KbffErrorResponse("forbidden", "Missing or invalid CSRF header"))
                return@post
            }
            val cookieName = loginBindingCookieName(config)
            val browserCookieName = browserGenerationCookieName(config)
            val bindingId = call.cookieValues(cookieName).singleOrNull()?.takeIf(::isValidLoginBindingId)
            val browserId = call.cookieValues(browserCookieName).singleOrNull()?.takeIf(::isValidLoginBindingId)
            val currentSessionId = logoutContext.transportId
            val hasExistingServerSession = logoutContext.session != null || logoutContext.claimedSnapshot != null
            val (parentSessionIds, pendingSessionIds) = try {
                val parentIds = if (hasExistingServerSession && currentSessionId != null) {
                    loginBindingCoordinator.revokeParent(currentSessionId)
                } else {
                    emptySet()
                }
                val pendingIds = when {
                    browserId != null -> loginBindingCoordinator.revokeBrowser(browserId)
                    bindingId != null -> loginBindingCoordinator.revoke(bindingId)
                    else -> emptySet()
                }
                parentIds to pendingIds
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                logger.warn("Logout failed: login revocation coordination is unavailable", failure)
                call.respond(
                    HttpStatusCode.ServiceUnavailable,
                    KbffErrorResponse("logout_unavailable", "Logout could not be completed")
                )
                return@post
            }
            val idsToRevoke = (parentSessionIds + pendingSessionIds + if (hasExistingServerSession) listOfNotNull(currentSessionId) else emptyList()).distinct()
            val sessionsRevoked = try {
                idsToRevoke.all { sessionId ->
                    if (sessionId == currentSessionId && logoutContext.claimedSnapshot != null) {
                        val refreshStorage = logoutContext.storage as? KbffRefreshSessionStorage
                            ?: return@all false
                        if (!refreshStorage.invalidateClaimedSession(sessionId, logoutContext.claimedSnapshot)) {
                            logoutContext.storage.invalidate(sessionId)
                        }
                        true
                    } else {
                        logoutContext.storage.invalidate(sessionId)
                        true
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                false
            }
            if (!sessionsRevoked) {
                logger.warn("Logout failed: session revocation did not complete")
                call.respond(
                    HttpStatusCode.ServiceUnavailable,
                    KbffErrorResponse("logout_unavailable", "Logout could not be completed")
                )
                return@post
            }

            val refreshCoordinator = call.application.attributes.getOrNull(KbffRefreshCoordinatorKey)
            idsToRevoke.forEach { revokedTransportId ->
                refreshCoordinator?.invalidate(revokedTransportId)
            }
            call.clearLoginBindingCookie(cookieName, config)
            call.clearBrowserGenerationCookie(browserCookieName, config)
            val logoutUrl = when (val logoutResult = oidcService.getLogoutUrl(session?.idToken)) {
                is arrow.core.Either.Left -> {
                    call.attributes.put(KbffExplicitClearKey, true)
                    call.sessions.clear<KbffSession>()
                    call.respondOidcError(logoutResult.value)
                    return@post
                }

                is arrow.core.Either.Right -> logoutResult.value
            }
            logger.info("Logging out user, session exists: {}", session != null)
            call.attributes.put(KbffExplicitClearKey, true)
            call.sessions.clear<KbffSession>()
            val redirectUrl = logoutUrl ?: "/"
            if (call.acceptsJson()) {
                call.respond(HttpStatusCode.OK, buildJsonObject {
                    put("redirectUrl", redirectUrl)
                })
            } else {
                call.respondRedirect(redirectUrl)
            }
        }
    }

    route("/bff/user") {
        get {
            call.disableAuthCaching()
            if (!call.isAllowedUserFetchMetadata()) {
                call.respond(
                    HttpStatusCode.Forbidden,
                    KbffErrorResponse("forbidden", "Cross-site or navigation request is not permitted")
                )
                return@get
            }
            val session = when (
                val resolution = call.resolveCoordinatedKbffSession(
                    oidcService = oidcService,
                    refreshCoordinator = refreshCoordinator,
                    refreshWindowMillis = 0
                )
            ) {
                is KbffSessionResolution.Active -> resolution.session
                KbffSessionResolution.RefreshClaimedElsewhere -> {
                    call.response.headers.append(HttpHeaders.RetryAfter, "1")
                    call.respond(
                        HttpStatusCode.ServiceUnavailable,
                        KbffErrorResponse("refresh_in_progress", "Session refresh in progress")
                    )
                    return@get
                }
                KbffSessionResolution.Unauthorized, KbffSessionResolution.RefreshableChallengeOnly -> {
                    call.clearKbffSessionIfNotClaimed()
                    call.respondUnauthorized()
                    return@get
                }
            }
            val csrfToken = session.csrfToken?.takeIf { it.isNotBlank() }
            if (csrfToken == null) {
                call.clearKbffSessionIfNotClaimed()
                call.respondUnauthorized()
                return@get
            }

            val exposedClaimTypes = config.security.exposedClaims.toSet()
            val mergedClaims = mergeSignedAndUserInfoClaims(session.claims, session.userInfoClaims)
                .filter { it.type in exposedClaimTypes }
            val logoutUrlClaim = KbffClaim("bff:logout_url", logoutPath)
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
                put("csrfToken", csrfToken)
            }
            call.respond(claimsArray)
        }
    }
}

private data class LogoutSessionContext(
    val storage: KbffSessionStorage,
    val transportId: String?,
    val session: KbffSession?,
    val claimedSnapshot: KbffClaimedSessionSnapshot?
)

@OptIn(InternalAPI::class)
private suspend fun ApplicationCall.resolveLogoutSessionContext(
    configuredStorage: KbffSessionStorage?
): LogoutSessionContext? {
    val storage = configuredStorage ?: return null
    val provider = application.attributes.getOrNull(SessionProvidersKey)
        ?.singleOrNull { it.type == KbffSession::class }
        ?: return null
    @Suppress("UNCHECKED_CAST")
    val typedProvider = provider as SessionProvider<KbffSession>
    val tracker = typedProvider.tracker as? SessionTrackerById<*> ?: return null
    if (tracker.storage !== storage) return null
    @Suppress("UNCHECKED_CAST")
    val typedTracker = tracker as SessionTrackerById<KbffSession>

    val transportId = try {
        typedProvider.transport.receive(this)
    } catch (_: Exception) {
        return null
    }?.takeIf { it.isNotBlank() }
    val session = try {
        sessions.get<KbffSession>()
    } catch (_: IllegalStateException) {
        null
    }
    if (session != null) {
        if (transportId == null) return null
        return LogoutSessionContext(storage, transportId, session, null)
    }
    if (transportId == null) return LogoutSessionContext(storage, null, null, null)

    val refreshStorage = storage as? KbffRefreshSessionStorage
        ?: return LogoutSessionContext(storage, transportId, null, null)
    val snapshot = try {
        refreshStorage.readClaimedSessionSnapshot(transportId)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        return null
    } ?: return LogoutSessionContext(storage, transportId, null, null)
    val claimedSession = try {
        typedTracker.serializer.deserialize(snapshot.value).also(typedTracker::validate)
    } catch (_: Exception) {
        return null
    }
    return LogoutSessionContext(storage, transportId, claimedSession, snapshot)
}

private val AUTH_SECURE_RANDOM = java.security.SecureRandom()

private fun generateSecureToken(): String {
    val bytes = ByteArray(32)
    AUTH_SECURE_RANDOM.nextBytes(bytes)
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}

private fun ApplicationCall.isSameOriginExpiredSessionLogout(security: SecurityConfiguration): Boolean {
    val fetchSite = request.headers["Sec-Fetch-Site"]?.trim()
    val csrfHeaders = request.headers.getAll(security.csrfHeaderName).orEmpty()
    val hasSingleCustomCsrfHeader = csrfHeaders.size == 1 && csrfHeaders.single().isNotBlank()
    return fetchSite.equals("same-origin", ignoreCase = true) && hasSingleCustomCsrfHeader
}

private val ALLOWED_USER_FETCH_SITES = setOf("same-origin", "none")
private val DISALLOWED_USER_FETCH_DESTS = setOf("document", "iframe", "frame", "embed", "object")
private val DISALLOWED_USER_FETCH_MODES = setOf("navigate", "nested-navigate")
private val CALLBACK_SINGLE_VALUE_PARAMS = listOf("code", "state", "error", "iss")

private fun ApplicationCall.isAllowedUserFetchMetadata(): Boolean {
    val fetchSites = request.headers.getAll("Sec-Fetch-Site").orEmpty()
    if (fetchSites.isNotEmpty()) {
        if (fetchSites.size > 1 || fetchSites.single().trim().lowercase() !in ALLOWED_USER_FETCH_SITES) {
            return false
        }
    }
    val fetchDests = request.headers.getAll("Sec-Fetch-Dest").orEmpty()
    if (fetchDests.any { it.trim().lowercase() in DISALLOWED_USER_FETCH_DESTS }) {
        return false
    }
    val fetchModes = request.headers.getAll("Sec-Fetch-Mode").orEmpty()
    if (fetchModes.any { it.trim().lowercase() in DISALLOWED_USER_FETCH_MODES }) {
        return false
    }
    return true
}

private fun ApplicationCall.disableAuthCaching() {
    response.headers.append(HttpHeaders.CacheControl, "no-store")
    response.headers.append(HttpHeaders.Pragma, "no-cache")
    if (response.headers["X-Content-Type-Options"] == null) {
        response.headers.append("X-Content-Type-Options", "nosniff")
    }
}

private fun ApplicationCall.kbffSessionTransportId(): String? = resolveKbffTransportSessionId()

private fun ApplicationCall.acceptsJson(): Boolean =
    request.headers.getAll(HttpHeaders.Accept).orEmpty()
        .asSequence()
        .flatMap { it.split(',').asSequence() }
        .map { it.trim().split(';') }
        .any { mediaRange ->
            val mediaType = mediaRange.firstOrNull()?.trim()
            val quality = mediaRange.drop(1)
                .firstOrNull { it.trim().startsWith("q=", ignoreCase = true) }
                ?.substringAfter('=')
                ?.toDoubleOrNull() ?: 1.0
            mediaType.equals(ContentType.Application.Json.toString(), ignoreCase = true) && quality > 0
        }

private suspend fun ApplicationCall.respondSessionConfigurationError() {
    respond(
        HttpStatusCode.InternalServerError,
        KbffErrorResponse("session_configuration_error", "Server-side session storage is required")
    )
}

private suspend fun ApplicationCall.respondInvalidLoginTransaction() {
    respond(HttpStatusCode.BadRequest, KbffErrorResponse("invalid_request", "Invalid login transaction"))
}

private fun loginBindingCookieName(configuration: KbffConfiguration): String =
    if (configuration.isProduction) "__Host-$LOGIN_BINDING_COOKIE" else LOGIN_BINDING_COOKIE

private fun browserGenerationCookieName(configuration: KbffConfiguration): String =
    if (configuration.isProduction) "__Host-$BROWSER_GENERATION_COOKIE" else BROWSER_GENERATION_COOKIE

private fun loginTransactionKey(state: String): String = "$LOGIN_TRANSACTION_PREFIX$state"

private fun isValidLoginBindingId(value: String): Boolean =
    value.length in 32..64 && value.all { it.isLetterOrDigit() || it == '-' || it == '_' }

private fun ApplicationCall.cookieValues(name: String): List<String> =
    request.headers.getAll(HttpHeaders.Cookie).orEmpty().flatMap { header ->
        header.split(';').mapNotNull { item ->
            val separator = item.indexOf('=')
            if (separator <= 0 || item.substring(0, separator).trim() != name) {
                null
            } else {
                item.substring(separator + 1).trim()
            }
        }
    }

private fun ApplicationCall.setLoginBindingCookie(
    name: String,
    bindingId: String,
    configuration: KbffConfiguration,
    loginTransactionTtlMillis: Long
) {
    val attributes = buildList {
        add("$name=$bindingId")
        add("Path=/")
        add("Max-Age=${loginTransactionTtlMillis / 1000}")
        add("HttpOnly")
        add("SameSite=Lax")
        if (configuration.isProduction) add("Secure")
    }
    response.headers.append(HttpHeaders.SetCookie, attributes.joinToString("; "))
}

private fun ApplicationCall.setBrowserGenerationCookie(
    name: String,
    browserId: String,
    configuration: KbffConfiguration,
    browserGenerationTtlMillis: Long
) {
    val attributes = buildList {
        add("$name=$browserId")
        add("Path=/")
        add("Max-Age=${browserGenerationTtlMillis / 1000}")
        add("HttpOnly")
        add("SameSite=Lax")
        if (configuration.isProduction) add("Secure")
    }
    response.headers.append(HttpHeaders.SetCookie, attributes.joinToString("; "))
}

private fun ApplicationCall.clearLoginBindingCookie(
    name: String,
    configuration: KbffConfiguration
) {
    val attributes = buildList {
        add("$name=")
        add("Path=/")
        add("Max-Age=0")
        add("HttpOnly")
        add("SameSite=Lax")
        if (configuration.isProduction) add("Secure")
    }
    response.headers.append(HttpHeaders.SetCookie, attributes.joinToString("; "))
}

private fun ApplicationCall.clearBrowserGenerationCookie(
    name: String,
    configuration: KbffConfiguration
) {
    val attributes = buildList {
        add("$name=")
        add("Path=/")
        add("Max-Age=0")
        add("HttpOnly")
        add("SameSite=Lax")
        if (configuration.isProduction) add("Secure")
    }
    response.headers.append(HttpHeaders.SetCookie, attributes.joinToString("; "))
}
