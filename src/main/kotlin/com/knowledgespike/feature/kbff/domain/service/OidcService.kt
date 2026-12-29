package com.knowledgespike.feature.kbff.domain.service

import arrow.core.Either
import arrow.core.left
import arrow.core.right
import com.knowledgespike.feature.kbff.domain.model.*
import com.knowledgespike.feature.kbff.domain.util.constantTimeEquals
import com.knowledgespike.feature.kbff.domain.util.createSslSocketFactory
import com.knowledgespike.feature.kbff.domain.util.loadCombinedTrustManager
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.source.JWKSetBasedJWKSource
import com.nimbusds.jose.jwk.source.JWKSetCacheRefreshEvaluator
import com.nimbusds.jose.jwk.source.JWKSourceBuilder
import com.nimbusds.jose.proc.BadJWSException
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.util.Resource
import com.nimbusds.jose.util.ResourceRetriever
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.ParseException
import com.nimbusds.oauth2.sdk.ResponseType
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.TokenResponse
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod
import com.nimbusds.oauth2.sdk.http.HTTPResponse
import com.nimbusds.oauth2.sdk.id.ClientID
import com.nimbusds.oauth2.sdk.id.State
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier
import com.nimbusds.oauth2.sdk.token.BearerAccessToken
import com.nimbusds.openid.connect.sdk.AuthenticationRequest
import com.nimbusds.openid.connect.sdk.Nonce
import com.nimbusds.openid.connect.sdk.claims.AccessTokenHash
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator
import io.ktor.client.*
import io.ktor.client.plugins.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.utils.io.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.*
import org.slf4j.LoggerFactory
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.*
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeoutException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory
import kotlin.time.Duration.Companion.milliseconds
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.resume

/**
 * Uses the supplied client's engine for discovery, token, PAR and UserInfo requests. The host
 * must configure that engine to validate certificate chains and HTTPS hostnames, including any
 * private CA required by the provider (for example via `kbffConfig.createOidcTrustManager()` on a
 * JSSE-backed client engine). Note that Ktor's pure-Kotlin `CIO` TLS implementation invokes only
 * 2-argument `checkServerTrusted(chain, authType)` without a JSSE `SSLEngine` and skips IP-literal
 * SAN checks unless verified explicitly; prefer a JSSE-backed engine or test every endpoint.
 * Pass a dedicated `HttpClient` instance to [OidcService] rather than sharing its engine with
 * `kbffProxyRoutes` so private OIDC trust anchors do not apply to upstream API proxy connections.
 *
 * JWKS uses a separate HTTPS transport with JVM default trust anchors plus the certificates in
 * `oidc.sslCertificatePath`, if set, and requires `X509ExtendedTrustManager` hostname/SAN
 * verification. `oidc.sslTrustAll` is deprecated and always rejected during validation. HTTP is
 * allowed only for development loopback endpoints; production endpoints must use HTTPS.
 */
class OidcService(
    httpClient: HttpClient,
    configuration: KbffConfiguration,
    jwksPoolSize: Int = DEFAULT_JWKS_POOL_SIZE,
    jwksQueueCapacity: Int = DEFAULT_JWKS_QUEUE_CAPACITY
) {
    internal val clientEngine = httpClient.engine
    private val configuration = configuration.snapshot()
    private val logger = LoggerFactory.getLogger(OidcService::class.java)

    private data class BoundedOidcResponse(
        val status: HttpStatusCode,
        val headers: Headers,
        val body: String
    )

    private val jwksSslSocketFactory: SSLSocketFactory
    private val jwksValidationExecutor: ThreadPoolExecutor
    private val jwksRequestExecutor: ThreadPoolExecutor
    private val jwksDisconnectExecutor: ThreadPoolExecutor

    init {
        require(jwksPoolSize > 0) { "jwksPoolSize must be positive" }
        require(jwksQueueCapacity > 0) { "jwksQueueCapacity must be positive" }
        this.configuration.validate()
        val customTrustManager = this.configuration.oidc.sslCertificatePath
            ?.takeIf { it.isNotBlank() }
            ?.let(::loadCombinedTrustManager)
        jwksSslSocketFactory = createSslSocketFactory(customTrustManager)
        jwksValidationExecutor = ThreadPoolExecutor(
            jwksPoolSize,
            jwksPoolSize,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(jwksQueueCapacity),
            { runnable -> Thread(runnable, "kbff-jwks-validation").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy()
        )
        jwksRequestExecutor = ThreadPoolExecutor(
            jwksPoolSize,
            jwksPoolSize,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(jwksQueueCapacity),
            { runnable -> Thread(runnable, "kbff-jwks-request").apply { isDaemon = true } },
            ThreadPoolExecutor.AbortPolicy()
        )
        jwksDisconnectExecutor = ThreadPoolExecutor(
            jwksPoolSize,
            jwksPoolSize,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(jwksQueueCapacity),
            { runnable -> Thread(runnable, "kbff-jwks-disconnect").apply { isDaemon = true } },
            ThreadPoolExecutor.DiscardPolicy()
        )
    }

    private val secureRandom = SecureRandom()
    private val oidcHttpClient = HttpClient(httpClient.engine) {
        install(HttpTimeout)
        followRedirects = false
    }
    private data class CachedMetadata(
        val metadata: OIDCProviderMetadata,
        val fetchedAt: Long
    )

    private val metadataMutex = Mutex()
    @Volatile
    private var metadataCache: CachedMetadata? = null
    private val metadataTtlMillis = 300_000L
    private data class CachedValidator(
        val issuer: String,
        val jwksUri: URI,
        val validator: IDTokenValidator,
        val source: JWKSetBasedJWKSource<SecurityContext>
    )

    @Volatile
    private var validatorCache: CachedValidator? = null
    private val jwksRefreshLock = Any()
    private val lastJwksRequestNanos = AtomicLong(
        System.nanoTime() - TimeUnit.MILLISECONDS.toNanos(JWKS_REFRESH_INTERVAL_MILLIS)
    )

    fun close() {
        oidcHttpClient.close()
        jwksValidationExecutor.shutdownNow()
        jwksRequestExecutor.shutdownNow()
        jwksDisconnectExecutor.shutdownNow()
    }

    fun generateState(): String = generateRandomString(32)
    fun generateNonce(): String = generateRandomString(32)
    fun generateCodeVerifier(): String = CodeVerifier().value

    fun generateCodeChallenge(codeVerifier: String): String {
        return CodeChallenge.compute(CodeChallengeMethod.S256, CodeVerifier(codeVerifier)).value
    }

    private fun generateRandomString(length: Int): String {
        val bytes = ByteArray(length)
        secureRandom.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    suspend fun getAuthorizationUrl(
        state: String,
        nonce: String,
        codeChallenge: String
    ): Either<OidcFlowError, String> {
        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val oidc = configuration.oidc
        val pushedRequestUri = when (
            val parResult = createPushedAuthorizationRequest(metadata, state, nonce, codeChallenge)
        ) {
            is Either.Left -> return parResult.value.left()
            is Either.Right -> parResult.value
        }

        if (pushedRequestUri != null) {
            return URLBuilder(metadata.authorizationEndpointURI.toString()).apply {
                parameters.append("client_id", oidc.clientId)
                parameters.append("request_uri", pushedRequestUri)
            }.buildString().right()
        }

        val request = AuthenticationRequest.Builder(
            ResponseType.CODE,
            Scope(*oidc.scopes.toTypedArray()),
            ClientID(oidc.clientId),
            URI.create(oidc.redirectUri)
        ).endpointURI(metadata.authorizationEndpointURI)
            .state(State(state))
            .nonce(Nonce(nonce))
            .build()

        return URLBuilder(request.toURI().toString()).apply {
            parameters.append("code_challenge", codeChallenge)
            parameters.append("code_challenge_method", "S256")
        }.buildString().right()
    }

    suspend fun validateCallbackIssuer(receivedIssuer: String?): Either<OidcFlowError, Unit> {
        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val expectedIssuer = metadata.issuer.toString()
        val requiresIss = metadata.supportsAuthorizationResponseIssuerParam()
        if (requiresIss || receivedIssuer != null) {
            if (receivedIssuer.isNullOrBlank() || !constantTimeEquals(receivedIssuer, expectedIssuer)) {
                logger.warn("Authorization callback issuer validation failed")
                return ValidationError("Authorization callback issuer mismatch or missing iss parameter").left()
            }
        }
        return Unit.right()
    }

    suspend fun exchangeCodeForTokens(
        code: String,
        codeVerifier: String,
        session: KbffSession? = null
    ): Either<OidcFlowError, KbffSession> {
        val expectedNonce = session?.nonce?.takeIf(String::isNotBlank)
            ?: return ValidationError("Missing nonce for ID token validation").left()
        val oidc = configuration.oidc
        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val tokenUrl = metadata.tokenEndpointURI.toString()

        logger.debug("Exchanging authorization code for tokens")

        val tokenResult = executeTokenRequest(
            tokenUrl = tokenUrl,
            metadata = metadata,
            parameters = Parameters.build {
                append("grant_type", "authorization_code")
                append("code", code)
                append("redirect_uri", oidc.redirectUri)
                append("code_verifier", codeVerifier)
            }
        )
        val (tokenResponse, responseBody) = when (tokenResult) {
            is Either.Left -> return tokenResult.value.left()
            is Either.Right -> tokenResult.value
        }

        if (!tokenResponse.indicatesSuccess()) {
            logger.warn("Token endpoint returned an error during code exchange")
            return InvalidTokenResponseError("Token endpoint returned an error during code exchange").left()
        }

        logger.info("Successfully exchanged code for tokens")
        val json = when (val parsed = parseJson(responseBody)) {
            is Either.Left -> return parsed.value.left()
            is Either.Right -> parsed.value
        }
        logRetrievedTokens("code exchange")
        val idToken = (json["id_token"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
            ?: return ValidationError("Token response did not contain an ID token").left()
        val accessToken = (json["access_token"] as? JsonPrimitive)?.contentOrNull
        val claims = when (val validationResult = parseAndValidateIdToken(idToken, expectedNonce, requireNonce = true, accessToken = accessToken)) {
            is Either.Left -> return validationResult.value.left()
            is Either.Right -> validationResult.value
        }
        return mapJsonToSession(json, session, idToken, claims)
    }

    suspend fun refreshTokens(refreshToken: String, session: KbffSession): Either<OidcFlowError, KbffSession> =
        refreshTokensInternal(refreshToken, session)

    internal suspend fun refreshTokensWithoutSessionValidation(refreshToken: String): Either<OidcFlowError, KbffSession> =
        refreshTokensInternal(refreshToken, null)

    private suspend fun refreshTokensInternal(refreshToken: String, session: KbffSession?): Either<OidcFlowError, KbffSession> {
        if (refreshToken.isBlank()) return ValidationError("Missing refresh token").left()
        if (session != null) {
            if (session.refreshToken.isNullOrBlank() || !constantTimeEquals(session.refreshToken, refreshToken)) {
                return ValidationError("Refresh token did not match the existing session").left()
            }
            if (!hasRefreshIdentity(session.claims)) {
                return ValidationError("Existing session did not contain the expected identity claims").left()
            }
        }
        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val tokenUrl = metadata.tokenEndpointURI.toString()

        logger.debug("Refreshing OIDC tokens")

        val tokenResult = executeTokenRequest(
            tokenUrl = tokenUrl,
            metadata = metadata,
            parameters = Parameters.build {
                append("grant_type", "refresh_token")
                append("refresh_token", refreshToken)
            }
        )
        val (tokenResponse, responseBody) = when (tokenResult) {
            is Either.Left -> return tokenResult.value.left()
            is Either.Right -> tokenResult.value
        }

        if (!tokenResponse.indicatesSuccess()) {
            logger.warn("Token endpoint returned an error during token refresh")
            return InvalidTokenResponseError("Token endpoint returned an error during token refresh").left()
        }

        logger.info("Successfully refreshed tokens")
        val json = when (val parsed = parseJson(responseBody)) {
            is Either.Left -> return parsed.value.left()
            is Either.Right -> parsed.value
        }
        logRetrievedTokens("token refresh")
        val replacementIdToken = (json["id_token"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
        val refreshedAccessToken = (json["access_token"] as? JsonPrimitive)?.contentOrNull
        val replacementClaims = when (val result = refreshedIdentityClaims(session, replacementIdToken, refreshedAccessToken)) {
            is Either.Left -> return result.value.left()
            is Either.Right -> result.value
        }
        val refreshedUserInfoClaims = when (
            val result = refreshedUserInfoClaims(session, json, replacementClaims)
        ) {
            is Either.Left -> return result.value.left()
            is Either.Right -> result.value
        }
        return mapJsonToSession(
            json = json,
            existingSession = session,
            idToken = replacementIdToken ?: session?.idToken,
            claims = replacementClaims,
            userInfoClaims = refreshedUserInfoClaims,
            fallbackRefreshToken = session?.refreshToken ?: refreshToken
        )
    }

    private suspend fun refreshedIdentityClaims(
        session: KbffSession?,
        replacementIdToken: String?,
        accessToken: String? = null
    ): Either<OidcFlowError, List<KbffClaim>> {
        if (replacementIdToken == null) {
            return if (session == null) {
                emptyList<KbffClaim>().right()
            } else {
                ValidationError("Token refresh response did not contain an ID token; reauthentication is required").left()
            }
        }
        val claims = when (
            val result = parseAndValidateIdToken(replacementIdToken, session?.nonce, requireNonce = false, accessToken = accessToken)
        ) {
            is Either.Left -> return result.value.left()
            is Either.Right -> result.value
        }
        if (session != null && !sameIdentity(session.claims, claims)) {
            return ValidationError("Refreshed ID token identity did not match the existing session").left()
        }
        return if (session != null) preserveAuthenticationTime(session.claims, claims) else claims.right()
    }

    private fun preserveAuthenticationTime(
        existingClaims: List<KbffClaim>,
        replacementClaims: List<KbffClaim>
    ): Either<OidcFlowError, List<KbffClaim>> {
        val original = existingClaims.filter { it.type == "auth_time" }
        val replacement = replacementClaims.filter { it.type == "auth_time" }
        if (original.size > 1 || replacement.size > 1) {
            return ValidationError("Invalid authentication time claims").left()
        }
        val originalTime = original.singleOrNull()?.value?.toLongOrNull()
        val replacementTime = replacement.singleOrNull()?.value?.toLongOrNull()
        if ((original.isNotEmpty() && (originalTime == null || originalTime < 0)) ||
            (replacement.isNotEmpty() && (replacementTime == null || replacementTime != originalTime))
        ) {
            return ValidationError("Refreshed ID token authentication time did not match the original session").left()
        }
        return (if (original.isNotEmpty() && replacement.isEmpty()) replacementClaims + original else replacementClaims).right()
    }

    private suspend fun refreshedUserInfoClaims(
        session: KbffSession?,
        tokenResponse: JsonObject,
        identityClaims: List<KbffClaim>
    ): Either<OidcFlowError, List<KbffClaim>> {
        if (session == null || session.userInfoClaims.isEmpty()) return emptyList<KbffClaim>().right()
        val expectedSubject = identityClaims.singleOrNull { it.type == "sub" }?.value
            ?.takeIf(String::isNotBlank)
            ?: return ValidationError("Existing session did not contain a validated subject").left()
        val accessToken = (tokenResponse["access_token"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
            ?: return InvalidTokenResponseError("Token refresh response did not contain an access token").left()
        return getUserInfoClaims(accessToken, expectedSubject, requireEndpoint = true)
    }

    private fun logRetrievedTokens(flow: String) {
        logger.info("Successfully retrieved tokens from identity server during {}", flow)
    }

    suspend fun getLogoutUrl(idToken: String?): Either<OidcFlowError, String?> {
        val oidc = configuration.oidc
        if (oidc.postLogoutRedirectUri.isEmpty()) return null.right()

        val postLogout = runCatching { URI.create(oidc.postLogoutRedirectUri.trim()) }.getOrNull()
        if (postLogout == null || !isValidPostLogoutRedirectUri(postLogout)) {
            return ValidationError("Configured postLogoutRedirectUri is invalid or uses an untrusted scheme").left()
        }

        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val endSessionEndpoint = metadata.endSessionEndpointURI ?: return null.right()

        return URLBuilder(endSessionEndpoint.toString()).apply {
            parameters.append("post_logout_redirect_uri", postLogout.toString())
            if (oidc.includeIdTokenHintInLogout && !idToken.isNullOrBlank()) {
                parameters.append("id_token_hint", idToken)
            } else if (oidc.clientId.isNotBlank()) {
                parameters.append("client_id", oidc.clientId)
            }
        }.buildString().right()
    }

    private fun isValidPostLogoutRedirectUri(uri: URI): Boolean {
        if (uri.host.isNullOrBlank() || uri.rawUserInfo != null || uri.rawFragment != null) return false
        return isAllowedEndpointScheme(uri)
    }

    private fun mapJsonToSession(
        json: JsonObject,
        existingSession: KbffSession?,
        idToken: String?,
        claims: List<KbffClaim>,
        userInfoClaims: List<KbffClaim> = existingSession?.userInfoClaims.orEmpty(),
        fallbackRefreshToken: String? = null
    ): Either<OidcFlowError, KbffSession> {
        val tokenType = (json["token_type"] as? JsonPrimitive)?.contentOrNull?.trim()
        if (tokenType == null || !tokenType.equals("Bearer", ignoreCase = true)) {
            return InvalidTokenResponseError("Token response did not specify a Bearer token_type").left()
        }
        val accessToken = (json["access_token"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
            ?: return InvalidTokenResponseError("Token response did not contain a valid access_token").left()
        val refreshToken = (json["refresh_token"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
            ?: fallbackRefreshToken
        val expiresIn = (json["expires_in"] as? JsonPrimitive)?.longOrNull
        if (expiresIn == null || expiresIn <= 0L) {
            return InvalidTokenResponseError("Token response did not contain a valid positive expires_in").left()
        }
        val maxLifetimeMillis = KbffSession.ABSOLUTE_TIMEOUT_MILLIS
        val expiresInMillis = if (expiresIn > maxLifetimeMillis / 1_000L) maxLifetimeMillis else expiresIn * 1_000L
        val expiresAt = System.currentTimeMillis() + expiresInMillis

        val session = existingSession?.copy() ?: KbffSession(UUID.randomUUID().toString())

        return session.copy(
            accessToken = accessToken,
            idToken = idToken,
            refreshToken = refreshToken,
            expiresAt = expiresAt,
            codeVerifier = null,
            state = null,
            returnUrl = null,
            claims = claims,
            userInfoClaims = userInfoClaims
        ).right()
    }

    suspend fun getUserInfoClaims(
        accessToken: String,
        expectedSubject: String? = null,
        requireEndpoint: Boolean = false
    ): Either<OidcFlowError, List<KbffClaim>> {
        if (expectedSubject.isNullOrBlank()) {
            return ValidationError("A validated subject is required for UserInfo").left()
        }
        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val userInfoUrl = metadata.userInfoEndpointURI?.toString()
            ?: return if (requireEndpoint) {
                ValidationError("OIDC metadata did not declare a UserInfo endpoint").left()
            } else {
                emptyList<KbffClaim>().right()
            }

        logger.debug("Fetching OIDC UserInfo claims")

        return try {
            val response = executeBounded(
                oidcHttpClient.prepareGet(userInfoUrl) {
                timeout {
                    connectTimeoutMillis = configuration.oidc.connectTimeoutMillis
                    socketTimeoutMillis = configuration.oidc.socketTimeoutMillis
                    requestTimeoutMillis = configuration.oidc.requestTimeoutMillis
                }
                bearerAuth(accessToken)
                }
            )

            if (response.status != HttpStatusCode.OK) {
                logger.warn("User info request failed with status {}", response.status)
                return NetworkError("UserInfo endpoint returned a non-success status").left()
            }

            val json = when (val parsed = parseJson(response.body)) {
                is Either.Left -> return parsed.value.left()
                is Either.Right -> parsed.value
            }
            val userInfoSubject = (json["sub"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
                ?: return ValidationError("UserInfo response did not contain a subject").left()
            if (userInfoSubject != expectedSubject) {
                return ValidationError("UserInfo subject did not match the validated ID token").left()
            }

            json.entries.flatMap { (key, element) ->
                if (isUserInfoProtocolClaim(key)) {
                    emptyList()
                } else {
                    when (element) {
                        is JsonArray -> element.mapNotNull { item ->
                            (item as? JsonPrimitive)?.takeUnless { it is JsonNull }?.contentOrNull?.let {
                                KbffClaim(key, it)
                            }
                        }
                        is JsonPrimitive -> if (element is JsonNull) {
                            emptyList()
                        } else {
                            element.contentOrNull?.let { listOf(KbffClaim(key, it)) }.orEmpty()
                        }
                        else -> emptyList()
                    }
                }
            }.right()
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (error: IOException) {
            logger.warn("Failed to fetch OIDC UserInfo response: {}", error::class.simpleName)
            NetworkError("Failed to fetch UserInfo response").left()
        } catch (error: Exception) {
            logger.warn("Failed to process OIDC UserInfo response: {}", error::class.simpleName)
            ValidationError("Failed to process UserInfo response").left()
        }
    }

    private suspend fun parseAndValidateIdToken(
        idToken: String,
        nonce: String?,
        requireNonce: Boolean,
        accessToken: String? = null
    ): Either<OidcFlowError, List<KbffClaim>> {
        return try {
            val metadata = when (val metadataResult = getProviderMetadata()) {
                is Either.Left -> {
                    logger.warn("Failed to load metadata for ID token validation")
                    return metadataResult.value.left()
                }

                is Either.Right -> metadataResult.value
            }

            val jwkSetUri = metadata.jwkSetURI
                ?: return ValidationError("OIDC metadata did not declare a JWKS URI").left()
            val validator = validatorFor(metadata, jwkSetUri)
            val claims = withTimeoutOrNull(configuration.oidc.requestTimeoutMillis) {
                validateIdTokenOffThread(validator, idToken, nonce, requireNonce)
            } ?: return ValidationError("Failed to validate ID token").left()
            if (claims.subject?.value.isNullOrBlank()) {
                return ValidationError("ID token did not contain a non-blank subject").left()
            }
            val jwtClaims = SignedJWT.parse(idToken).jwtClaimsSet
            val audiences = jwtClaims.audience
            val trustedAudiences = configuration.oidc.trustedIdTokenAudiences + configuration.oidc.clientId
            if (
                audiences.isEmpty() || audiences.size != audiences.toSet().size ||
                configuration.oidc.clientId !in audiences || audiences.any { it !in trustedAudiences }
            ) {
                return ValidationError("ID token audience was not trusted for this client").left()
            }
            val authorizedParty = jwtClaims.getStringClaim("azp")
            if (
                (authorizedParty != null && authorizedParty != configuration.oidc.clientId) ||
                (audiences.size > 1 && authorizedParty != configuration.oidc.clientId)
            ) {
                return ValidationError("ID token authorized party did not match this client").left()
            }
            val rawNotBefore = jwtClaims.getClaim("nbf")
            val notBefore = jwtClaims.notBeforeTime
            if (rawNotBefore != null && notBefore == null) {
                return ValidationError("ID token not-before claim was invalid").left()
            }
            if (notBefore != null && notBefore.time > System.currentTimeMillis() + ID_TOKEN_NBF_CLOCK_SKEW_MILLIS) {
                return ValidationError("ID token is not yet valid").left()
            }
            if (!requireNonce && claims.getStringClaim("nonce")?.let { !constantTimeEquals(nonce, it) } == true) {
                return ValidationError("Refreshed ID token nonce did not match the original nonce").left()
            }
            val declaredAtHash = claims.getStringClaim("at_hash")
            if (declaredAtHash != null) {
                val token = accessToken?.takeIf(String::isNotBlank)
                    ?: return ValidationError("ID token contained at_hash without a corresponding access_token").left()
                val jwsAlgorithm = SignedJWT.parse(idToken).header.algorithm
                val expectedAtHash = AccessTokenHash.compute(BearerAccessToken(token), jwsAlgorithm, null)?.value
                    ?: return ValidationError("Unable to compute at_hash for ID token algorithm").left()
                if (!constantTimeEquals(declaredAtHash, expectedAtHash)) {
                    logger.warn("ID token at_hash did not match access_token")
                    return ValidationError("ID token at_hash did not match access_token").left()
                }
            }
            claims.toJSONObject().entries.flatMap { (key, value) ->
                when (value) {
                    null -> emptyList()
                    is Iterable<*> -> value.mapNotNull { item -> item?.toString()?.let { KbffClaim(key, it) } }
                    else -> listOf(KbffClaim(key, value.toString()))
                }
            }.right()
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (e: Exception) {
            logger.warn("Failed to validate ID token: {}", e::class.simpleName)
            ValidationError("Failed to validate ID token").left()
        }
    }

    private fun validatorFor(metadata: OIDCProviderMetadata, jwkSetUri: URI): CachedValidator = synchronized(this) {
        val issuer = metadata.issuer.toString()
        validatorCache?.takeIf { it.issuer == issuer && it.jwksUri == jwkSetUri } ?: run {
            val source = JWKSourceBuilder.create<SecurityContext>(jwkSetUri.toURL(), createJwksResourceRetriever())
                .cache(JWKS_CACHE_TTL_MILLIS, configuration.oidc.requestTimeoutMillis)
                .refreshAheadCache(false)
                .rateLimited(JWKS_REFRESH_INTERVAL_MILLIS)
                .retrying(false)
                .outageTolerant(false)
                .build() as JWKSetBasedJWKSource<SecurityContext>
            val selector = JWSVerificationKeySelector(JWSAlgorithm.RS256, source)
            val validator = IDTokenValidator(metadata.issuer, ClientID(configuration.oidc.clientId), selector, null)
            CachedValidator(issuer, jwkSetUri, validator, source).also { validatorCache = it }
        }
    }

    private suspend fun validateIdTokenOffThread(
        cached: CachedValidator,
        idToken: String,
        nonce: String?,
        requireNonce: Boolean
    ) = suspendCancellableCoroutine { continuation ->
        val task = FutureTask {
            try {
                val validationNonce = nonce?.takeIf(String::isNotBlank)?.takeIf { requireNonce }?.let(::Nonce)
                val token = SignedJWT.parse(idToken)
                val claims = try {
                    cached.validator.validate(token, validationNonce)
                } catch (_: BadJWSException) {
                    synchronized(jwksRefreshLock) {
                        try {
                            cached.validator.validate(token, validationNonce)
                        } catch (_: BadJWSException) {
                            cached.source.jwkSetSource.getJWKSet(
                                JWKSetCacheRefreshEvaluator.forceRefresh(), System.currentTimeMillis(), null
                            )
                            cached.validator.validate(token, validationNonce)
                        }
                    }
                }
                continuation.resume(claims)
            } catch (error: Exception) {
                continuation.resumeWithException(error)
            }
        }
        continuation.invokeOnCancellation {
            task.cancel(true)
            jwksValidationExecutor.remove(task)
        }
        try {
            jwksValidationExecutor.execute(task)
            if (task.isCancelled) jwksValidationExecutor.remove(task)
        } catch (error: RejectedExecutionException) {
            continuation.resumeWithException(error)
        }
    }

    private suspend fun getProviderMetadata(): Either<OidcFlowError, OIDCProviderMetadata> {
        return withTimeoutOrNull(configuration.oidc.requestTimeoutMillis) {
            val now = System.currentTimeMillis()
            metadataCache?.takeIf { now - it.fetchedAt <= metadataTtlMillis }
                ?.let { return@withTimeoutOrNull it.metadata.right() }

            metadataMutex.withLock {
                val lockedNow = System.currentTimeMillis()
                metadataCache?.takeIf { lockedNow - it.fetchedAt <= metadataTtlMillis }
                    ?.let { return@withLock it.metadata.right() }

                val discoveryUri = resolveDiscoveryUri()
                    ?: return@withLock ValidationError("OIDC discovery URL is outside the configured trust policy").left()
                var lastError: Exception? = null

                repeat(3) { attempt ->
                    val discovered = try {
                        fetchProviderMetadata(discoveryUri)
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        logger.warn("OIDC discovery request failed on attempt {}", attempt + 1)
                        lastError = error
                        if (attempt < 2) kotlinx.coroutines.delay((1000L * (attempt + 1)).milliseconds)
                        return@repeat
                    }

                    when (val validationResult = validateProviderMetadata(discovered)) {
                        is Either.Left -> return@withLock validationResult.value.left()
                        is Either.Right -> {
                            metadataCache = CachedMetadata(
                                metadata = validationResult.value,
                                fetchedAt = System.currentTimeMillis()
                            )
                            return@withLock validationResult.value.right()
                        }
                    }
                }

                metadataFetchError(lastError)
            }
        } ?: NetworkError("OIDC discovery exceeded its total deadline").left()
    }

    private fun resolveDiscoveryUri(): String? {
        val authority = configuration.oidc.authority.trim()
        val discoveryUri = configuration.oidc.discoveryUrl.takeIf { it.isNotBlank() }?.trim()
            ?: (if (authority.endsWith("/")) authority else "$authority/")
                .plus(".well-known/openid-configuration")
        val discoveryEndpoint = runCatching { URI.create(discoveryUri) }.getOrNull()
        return discoveryUri.takeIf { discoveryEndpoint != null && isTrustedEndpoint(discoveryEndpoint) }
    }

    private suspend fun fetchProviderMetadata(discoveryUri: String): OIDCProviderMetadata {
        logger.debug("Requesting OIDC discovery metadata")
        val response = executeBounded(
            oidcHttpClient.prepareGet(discoveryUri) {
                timeout {
                    connectTimeoutMillis = configuration.oidc.connectTimeoutMillis
                    socketTimeoutMillis = configuration.oidc.socketTimeoutMillis
                    requestTimeoutMillis = configuration.oidc.requestTimeoutMillis
                }
            }
        )
        if (response.status != HttpStatusCode.OK) {
            throw IOException("OIDC discovery returned a non-success status")
        }
        if (response.body.isBlank()) throw ParseException("OIDC metadata response was empty")
        return OIDCProviderMetadata.parse(response.body)
    }

    private fun validateProviderMetadata(
        discovered: OIDCProviderMetadata
    ): Either<OidcFlowError, OIDCProviderMetadata> {
        if (discovered.issuer.toString() != configuration.oidc.authority.trim()) {
            return ValidationError("OIDC discovery issuer did not match the configured authority").left()
        }
        val issuerUri = runCatching { URI.create(discovered.issuer.toString()) }.getOrNull()
        if (issuerUri == null || !isTrustedEndpoint(issuerUri)) {
            return ValidationError("OIDC issuer is outside the configured trust policy").left()
        }
        if (
            discovered.authorizationEndpointURI == null ||
            discovered.tokenEndpointURI == null ||
            discovered.jwkSetURI == null
        ) {
            return ValidationError("OIDC metadata is missing required authorization, token, or JWKS endpoints").left()
        }
        val endpoints = listOfNotNull(
            discovered.authorizationEndpointURI,
            discovered.tokenEndpointURI,
            discovered.userInfoEndpointURI,
            discovered.jwkSetURI,
            discovered.pushedAuthorizationRequestEndpointURI,
            discovered.endSessionEndpointURI
        )
        return if (endpoints.all(::isTrustedEndpoint)) {
            discovered.right()
        } else {
            ValidationError("OIDC metadata contains an endpoint outside the configured trust policy").left()
        }
    }

    private fun metadataFetchError(error: Exception?): Either<OidcFlowError, OIDCProviderMetadata> =
        when (error) {
            is ParseException -> MetadataUnavailableError("Failed to parse OIDC metadata").left()
            is IOException -> NetworkError("Failed to resolve OIDC metadata").left()
            else -> MetadataUnavailableError("Failed to resolve OIDC metadata").left()
        }

    private suspend fun executeTokenRequest(
        tokenUrl: String,
        metadata: OIDCProviderMetadata,
        parameters: Parameters
    ): Either<OidcFlowError, Pair<TokenResponse, String>> {
        val authMethod = when (val result = resolveTokenAuthMethod(metadata)) {
            is Either.Left -> return result.value.left()
            is Either.Right -> result.value
        }
        return sendTokenRequest(tokenUrl, parameters, authMethod)
    }

    private suspend fun sendTokenRequest(
        tokenUrl: String,
        parameters: Parameters,
        tokenAuthMethod: TokenAuthMethod
    ): Either<OidcFlowError, Pair<TokenResponse, String>> {
        val oidc = configuration.oidc
        val response = try {
            executeBounded(oidcHttpClient.preparePost(tokenUrl) {
                timeout {
                    connectTimeoutMillis = oidc.connectTimeoutMillis
                    socketTimeoutMillis = oidc.socketTimeoutMillis
                    requestTimeoutMillis = oidc.requestTimeoutMillis
                }
                contentType(ContentType.Application.FormUrlEncoded)
                setBody(
                    Parameters.build {
                        appendAll(parameters)
                        when (tokenAuthMethod) {
                            TokenAuthMethod.NONE -> append("client_id", oidc.clientId)
                            TokenAuthMethod.CLIENT_SECRET_POST -> {
                                append("client_id", oidc.clientId)
                                append("client_secret", oidc.clientSecret)
                            }

                            TokenAuthMethod.CLIENT_SECRET_BASIC -> {
                                headers.append(
                                    HttpHeaders.Authorization,
                                    buildBasicAuthHeader(oidc.clientId, oidc.clientSecret)
                                )
                            }
                        }
                    }.formUrlEncode()
                )
            })
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (_: IOException) {
            logger.warn("OIDC token endpoint request failed due to a network error")
            return NetworkError("Token request network failure").left()
        } catch (error: Exception) {
            logger.warn("OIDC token endpoint request failed unexpectedly: {}", error::class.simpleName)
            return NetworkError("Token request failed").left()
        }
        val tokenResponse = try {
            TokenResponse.parse(HTTPResponse(response.status.value).apply {
                setHeader(
                    HttpHeaders.ContentType,
                    response.headers[HttpHeaders.ContentType] ?: ContentType.Application.Json.toString()
                )
                setBody(response.body)
            })
        } catch (_: ParseException) {
            logger.warn("Failed to parse OIDC token response")
            return ParseValidationError("Failed to parse token response").left()
        }

        return (tokenResponse to response.body).right()
    }

    private fun resolveTokenAuthMethod(metadata: OIDCProviderMetadata): Either<OidcFlowError, TokenAuthMethod> {
        val method = when (configuration.oidc.clientAuthenticationMethod) {
            OidcClientAuthenticationMethod.CLIENT_SECRET_BASIC -> TokenAuthMethod.CLIENT_SECRET_BASIC
            OidcClientAuthenticationMethod.CLIENT_SECRET_POST -> TokenAuthMethod.CLIENT_SECRET_POST
            OidcClientAuthenticationMethod.NONE -> TokenAuthMethod.NONE
        }
        if (method != TokenAuthMethod.NONE && configuration.oidc.clientSecret.isBlank()) {
            return ValidationError("A client secret is required for the configured authentication method").left()
        }
        val supportedMethods = metadata.tokenEndpointAuthMethods
        val nimbusMethod = when (method) {
            TokenAuthMethod.CLIENT_SECRET_BASIC -> ClientAuthenticationMethod.CLIENT_SECRET_BASIC
            TokenAuthMethod.CLIENT_SECRET_POST -> ClientAuthenticationMethod.CLIENT_SECRET_POST
            TokenAuthMethod.NONE -> ClientAuthenticationMethod.NONE
        }
        if (!supportedMethods.isNullOrEmpty() && nimbusMethod !in supportedMethods) {
            return ValidationError("Configured client authentication method is not supported by the provider").left()
        }
        return method.right()
    }


    private suspend fun createPushedAuthorizationRequest(
        metadata: OIDCProviderMetadata,
        state: String,
        nonce: String,
        codeChallenge: String
    ): Either<OidcFlowError, String?> {
        val requiresPar = metadata.requiresPushedAuthorizationRequests()
        val pushedAuthorizationRequestEndpoint = metadata.pushedAuthorizationRequestEndpointURI
            ?: return if (requiresPar) {
                ValidationError("Provider requires PAR but metadata does not declare a PAR endpoint").left()
            } else {
                null.right()
            }
        val authMethod = when (val result = resolveTokenAuthMethod(metadata)) {
            is Either.Left -> return result.value.left()
            is Either.Right -> result.value
        }
        val oidc = configuration.oidc

        return try {
            val response = executeBounded(oidcHttpClient.preparePost(pushedAuthorizationRequestEndpoint.toString()) {
                timeout {
                    connectTimeoutMillis = oidc.connectTimeoutMillis
                    socketTimeoutMillis = oidc.socketTimeoutMillis
                    requestTimeoutMillis = oidc.requestTimeoutMillis
                }
                contentType(ContentType.Application.FormUrlEncoded)
                setBody(
                    Parameters.build {
                        append("client_id", oidc.clientId)
                        append("response_type", "code")
                        append("redirect_uri", oidc.redirectUri)
                        append("state", state)
                        append("nonce", nonce)
                        append("scope", oidc.scopes.joinToString(" "))
                        append("code_challenge", codeChallenge)
                        append("code_challenge_method", "S256")
                        if (authMethod == TokenAuthMethod.CLIENT_SECRET_POST) {
                            append("client_secret", oidc.clientSecret)
                        }
                    }.formUrlEncode()
                )
                if (authMethod == TokenAuthMethod.CLIENT_SECRET_BASIC) {
                    headers.append(
                        HttpHeaders.Authorization,
                        buildBasicAuthHeader(oidc.clientId, oidc.clientSecret)
                    )
                }
            })

            if (!response.status.isSuccess()) {
                logger.warn("PAR endpoint returned non-success status: {}", response.status)
                return NetworkError("PAR endpoint returned a non-success status").left()
            }

            val json = when (val parsed = parseJson(response.body)) {
                is Either.Left -> return parsed.value.left()
                is Either.Right -> parsed.value
            }
            val requestUri = (json["request_uri"] as? JsonPrimitive)?.contentOrNull
            if (!isValidPushedRequestUri(requestUri)) {
                logger.warn("PAR endpoint returned a blank or malformed request_uri")
                return ValidationError("PAR endpoint returned an invalid request_uri").left()
            }
            requestUri.right()
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (error: IOException) {
            logger.warn("PAR endpoint request failed due to a network error: {}", error::class.simpleName)
            NetworkError("PAR request network failure").left()
        } catch (error: Exception) {
            logger.warn("Failed to create PAR request: {}", error::class.simpleName)
            ValidationError("Failed to create PAR request").left()
        }
    }

    private fun isValidPushedRequestUri(value: String?): Boolean {
        if (value.isNullOrBlank()) return false
        if (value.any { it.isWhitespace() || it.isISOControl() }) return false
        val uri = runCatching { URI.create(value) }.getOrNull() ?: return false
        return !uri.scheme.isNullOrBlank()
    }

    private fun buildBasicAuthHeader(clientId: String, clientSecret: String): String {
        val encodedClientId = URLEncoder.encode(clientId, StandardCharsets.UTF_8)
        val encodedClientSecret = URLEncoder.encode(clientSecret, StandardCharsets.UTF_8)
        val credentials = Base64.getEncoder()
            .encodeToString("$encodedClientId:$encodedClientSecret".toByteArray(StandardCharsets.UTF_8))
        return "Basic $credentials"
    }

    private suspend fun readBodyBounded(
        response: HttpResponse,
        maxBytes: Int = MAX_OIDC_RESPONSE_BYTES
    ): String {
        val channel = response.bodyAsChannel()
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(DEFAULT_READ_BUFFER_SIZE)
        var totalBytes = 0
        while (!channel.isClosedForRead) {
            val read = channel.readAvailable(buffer, 0, buffer.size)
            if (read == -1) break
            if (read == 0) continue
            totalBytes += read
            if (totalBytes > maxBytes) {
                throw IOException("OIDC response exceeds the configured size limit")
            }
            output.write(buffer, 0, read)
        }
        return output.toString(StandardCharsets.UTF_8)
    }

    private suspend fun executeBounded(statement: HttpStatement): BoundedOidcResponse =
        statement.execute { response ->
            BoundedOidcResponse(
                status = response.status,
                headers = response.headers,
                body = readBodyBounded(response)
            )
        }

    private fun parseJson(responseBody: String): Either<OidcFlowError, JsonObject> {
        return try {
            Json.parseToJsonElement(responseBody).jsonObject.right()
        } catch (_: Exception) {
            logger.warn("Failed to parse OIDC response JSON")
            ParseValidationError("Failed to parse token response JSON").left()
        }
    }

    private fun createJwksResourceRetriever(): ResourceRetriever = ResourceRetriever { url ->
        val endpoint = runCatching { URI.create(url.toString()) }.getOrNull()
        if (endpoint == null || !isTrustedEndpoint(endpoint)) {
            throw IOException("JWKS endpoint is outside the configured trust policy")
        }
        checkJwksRateLimit()

        val oidc = configuration.oidc
        val connection = url.openConnection() as? HttpURLConnection
            ?: throw IOException("Unsupported JWKS connection type")
        if (connection is HttpsURLConnection) {
            connection.sslSocketFactory = jwksSslSocketFactory
            // Do not allow a JVM-wide permissive verifier to override a failed hostname check.
            connection.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> false }
        }
        connection.instanceFollowRedirects = false
        connection.connectTimeout = clampTimeoutMillis(oidc.connectTimeoutMillis)
        connection.readTimeout = clampTimeoutMillis(oidc.socketTimeoutMillis)
        val request = FutureTask {
            try {
                if (connection.responseCode !in 200..299) {
                    throw IOException("JWKS endpoint returned a non-success status")
                }
                val content = connection.inputStream.use { it.readNBytes(MAX_JWKS_BYTES + 1) }
                if (content.size > MAX_JWKS_BYTES) {
                    throw IOException("JWKS response exceeds the configured size limit")
                }
                Resource(String(content, StandardCharsets.UTF_8), connection.contentType)
            } finally {
                connection.disconnect()
            }
        }
        try {
            jwksRequestExecutor.execute(request)
        } catch (_: RejectedExecutionException) {
            connection.disconnect()
            throw IOException("JWKS retrieval capacity is full")
        }
        try {
            request.get(oidc.requestTimeoutMillis, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            request.cancel(true)
            jwksRequestExecutor.remove(request)
            disconnectJwksConnection(connection)
            throw IOException("JWKS request exceeded its total deadline")
        } catch (interrupted: InterruptedException) {
            request.cancel(true)
            jwksRequestExecutor.remove(request)
            disconnectJwksConnection(connection)
            Thread.currentThread().interrupt()
            throw IOException("JWKS request was interrupted", interrupted)
        } catch (failure: ExecutionException) {
            throw (failure.cause as? IOException ?: IOException("JWKS retrieval failed", failure.cause))
        }
    }

    private fun checkJwksRateLimit() {
        val minIntervalNanos = TimeUnit.MILLISECONDS.toNanos(JWKS_REFRESH_INTERVAL_MILLIS)
        while (true) {
            val previous = lastJwksRequestNanos.get()
            val now = System.nanoTime()
            if (now - previous < minIntervalNanos) {
                throw IOException("JWKS retrieval rate limit reached")
            }
            if (lastJwksRequestNanos.compareAndSet(previous, now)) {
                return
            }
        }
    }

    private fun isTrustedEndpoint(endpoint: URI): Boolean {
        if (endpoint.rawUserInfo != null || endpoint.rawFragment != null) return false
        if (!isAllowedEndpointScheme(endpoint)) return false
        if (endpoint.scheme.equals("https", ignoreCase = true) && endpoint.host?.let(::isIpLiteralHost) == true) {
            return false
        }
        val endpointOrigin = normalizedOrigin(endpoint) ?: return false
        return endpointOrigin in configuredTrustedOrigins()
    }

    private fun isIpLiteralHost(host: String): Boolean {
        val normalizedHost = host.removePrefix("[").removeSuffix("]")
        return normalizedHost.isNotEmpty() &&
            (':' in normalizedHost || normalizedHost.all { it.isDigit() || it == '.' })
    }

    private fun disconnectJwksConnection(connection: HttpURLConnection) {
        try {
            jwksDisconnectExecutor.execute { connection.disconnect() }
        } catch (_: Exception) {
            // Best-effort async disconnect on timeout/interruption
        }
    }

    private fun isAllowedEndpointScheme(endpoint: URI): Boolean {
        val scheme = endpoint.scheme?.lowercase() ?: return false
        if (scheme == "https") return true
        val host = endpoint.host?.lowercase() ?: return false
        return scheme == "http" && !configuration.isProduction && host.isLoopbackHost()
    }

    private fun configuredTrustedOrigins(): Set<String> {
        val authority = runCatching { URI.create(configuration.oidc.authority.trim()) }.getOrNull()
        return buildSet {
            authority?.let { normalizedOrigin(it)?.let(::add) }
            configuration.oidc.allowedEndpointOrigins.forEach { value ->
                normalizedAllowedOrigin(value)?.let(::add)
            }
        }
    }

    private fun normalizedAllowedOrigin(value: String): String? {
        val uri = runCatching { URI.create(value) }.getOrNull() ?: return null
        if (
            (!uri.rawPath.isNullOrEmpty() && uri.rawPath != "/") ||
            uri.rawQuery != null || uri.rawFragment != null || uri.rawUserInfo != null
        ) {
            return null
        }
        return normalizedOrigin(uri)
    }

    private fun normalizedOrigin(uri: URI): String? {
        val scheme = uri.scheme?.lowercase() ?: return null
        val host = uri.host?.lowercase() ?: return null
        if (scheme !in setOf("http", "https") || uri.rawUserInfo != null) return null
        val defaultPort = if (scheme == "https") 443 else 80
        val port = uri.port.takeIf { it >= 0 && it != defaultPort }
        val formattedHost = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
        return "$scheme://$formattedHost${port?.let { ":$it" }.orEmpty()}"
    }

    private fun String.isLoopbackHost(): Boolean {
        val normalized = removePrefix("[").removeSuffix("]")
        return normalized == "localhost" || normalized == "127.0.0.1" || normalized == "::1"
    }

    private fun hasRefreshIdentity(claims: List<KbffClaim>): Boolean =
        claims.singleOrNull { it.type == "iss" }?.value == configuration.oidc.authority.trim() &&
            !claims.singleOrNull { it.type == "sub" }?.value.isNullOrBlank() &&
            claims.any { it.type == "aud" && it.value == configuration.oidc.clientId }

    private fun sameIdentity(existingClaims: List<KbffClaim>, replacementClaims: List<KbffClaim>): Boolean {
        val existingIssuer = existingClaims.singleOrNull { it.type == "iss" }?.value
        val replacementIssuer = replacementClaims.singleOrNull { it.type == "iss" }?.value
        val existingSubject = existingClaims.singleOrNull { it.type == "sub" }?.value
        val replacementSubject = replacementClaims.singleOrNull { it.type == "sub" }?.value
        val existingAudiences = existingClaims.filter { it.type == "aud" }.map { it.value }.toSet()
        val replacementAudiences = replacementClaims.filter { it.type == "aud" }.map { it.value }.toSet()

        return !existingIssuer.isNullOrBlank() && existingIssuer == replacementIssuer &&
            !existingSubject.isNullOrBlank() && existingSubject == replacementSubject &&
            existingAudiences.isNotEmpty() && existingAudiences == replacementAudiences
    }

    internal companion object {
        const val MAX_JWKS_BYTES = 1024 * 1024
        const val MAX_OIDC_RESPONSE_BYTES = 1024 * 1024
        private const val ID_TOKEN_NBF_CLOCK_SKEW_MILLIS = 60_000L
        private const val JWKS_CACHE_TTL_MILLIS = 300_000L
        private const val JWKS_REFRESH_INTERVAL_MILLIS = 1_000L
        private const val DEFAULT_READ_BUFFER_SIZE = 8192
        private const val DEFAULT_JWKS_POOL_SIZE = 4
        private const val DEFAULT_JWKS_QUEUE_CAPACITY = 64

        fun clampTimeoutMillis(millis: Long): Int =
            millis.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
    }

    private enum class TokenAuthMethod {
        NONE,
        CLIENT_SECRET_POST,
        CLIENT_SECRET_BASIC
    }

}

private val USERINFO_PROTOCOL_CLAIM_DENYLIST = setOf(
    "iss",
    "aud",
    "azp",
    "nonce",
    "auth_time",
    "acr",
    "amr",
    "at_hash",
    "c_hash",
    "sid",
    "iat",
    "exp",
    "nbf",
    "jti"
)

internal fun isUserInfoProtocolClaim(claimType: String): Boolean =
    claimType.lowercase(Locale.ROOT) in USERINFO_PROTOCOL_CLAIM_DENYLIST ||
        claimType.startsWith("bff:", ignoreCase = true)

internal fun mergeSignedAndUserInfoClaims(
    signedClaims: List<KbffClaim>,
    userInfoClaims: List<KbffClaim>
): List<KbffClaim> {
    val filteredSigned = signedClaims.filterNot { it.type.startsWith("bff:", ignoreCase = true) }
    val hasSignedSub = filteredSigned.any { it.type.equals("sub", ignoreCase = true) }
    val filteredUserInfo = userInfoClaims.filterNot { claim ->
        isUserInfoProtocolClaim(claim.type) || (hasSignedSub && claim.type.equals("sub", ignoreCase = true))
    }
    return (filteredSigned + filteredUserInfo).distinctBy { it.type to it.value }
}
