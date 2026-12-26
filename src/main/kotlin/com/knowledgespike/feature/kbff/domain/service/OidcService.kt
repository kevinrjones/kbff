package com.knowledgespike.feature.kbff.domain.service

import arrow.core.*
import com.knowledgespike.feature.kbff.domain.model.*
import com.knowledgespike.feature.kbff.domain.model.ValidationError
import com.knowledgespike.feature.kbff.domain.util.constantTimeEquals
import com.knowledgespike.feature.kbff.domain.util.createSslSocketFactory
import com.knowledgespike.feature.kbff.domain.util.loadCombinedTrustManager
import com.nimbusds.jose.JWSAlgorithm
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
import com.nimbusds.openid.connect.sdk.AuthenticationRequest
import com.nimbusds.openid.connect.sdk.Nonce
import com.nimbusds.jose.util.Resource
import com.nimbusds.jose.util.ResourceRetriever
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
import kotlinx.serialization.json.*
import org.slf4j.LoggerFactory
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.*
import kotlin.time.Duration.Companion.milliseconds

class OidcService(
    httpClient: HttpClient,
    private val configuration: KbffConfiguration
) {
    private val logger = LoggerFactory.getLogger(OidcService::class.java)

    private val customSslSocketFactory: SSLSocketFactory?

    init {
        configuration.validate()
        customSslSocketFactory = configuration.oidc.sslCertificatePath
            ?.takeIf { it.isNotBlank() }
            ?.let { certPath -> createSslSocketFactory(loadCombinedTrustManager(certPath)) }
        if (configuration.oidc.sslTrustAll) {
            logger.warn("sslTrustAll=true is enabled. This should only be used in development/test environments.")
        }
    }

    private val secureRandom = SecureRandom()
    private val oidcHttpClient = HttpClient(httpClient.engine) {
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

    fun close() {
        oidcHttpClient.close()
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
        val idToken = json["id_token"]?.jsonPrimitive?.contentOrNull?.takeIf(String::isNotBlank)
            ?: return ValidationError("Token response did not contain an ID token").left()
        val claims = when (val validationResult = parseAndValidateIdToken(idToken, expectedNonce, requireNonce = true)) {
            is Either.Left -> return validationResult.value.left()
            is Either.Right -> validationResult.value
        }
        return mapJsonToSession(json, session, idToken, claims).right()
    }

    suspend fun refreshTokens(refreshToken: String, session: KbffSession? = null): Either<OidcFlowError, KbffSession> {
        val oidc = configuration.oidc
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
        val replacementIdToken = json["id_token"]?.jsonPrimitive?.contentOrNull?.takeIf(String::isNotBlank)
        val replacementClaims = if (replacementIdToken == null) {
            session?.claims.orEmpty()
        } else {
            val validatedClaims = when (
                val validationResult = parseAndValidateIdToken(
                    replacementIdToken,
                    session?.nonce,
                    requireNonce = false
                )
            ) {
                is Either.Left -> return validationResult.value.left()
                is Either.Right -> validationResult.value
            }
            if (session != null && !sameIdentity(session.claims, validatedClaims)) {
                return ValidationError("Refreshed ID token identity did not match the existing session").left()
            }
            validatedClaims
        }
        return mapJsonToSession(
            json = json,
            existingSession = session,
            idToken = replacementIdToken ?: session?.idToken,
            claims = replacementClaims,
            fallbackRefreshToken = session?.refreshToken ?: refreshToken
        ).right()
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
        fallbackRefreshToken: String? = null
    ): KbffSession {
        val accessToken = json["access_token"]?.jsonPrimitive?.content
        val refreshToken = json["refresh_token"]?.jsonPrimitive?.contentOrNull?.takeIf(String::isNotBlank)
            ?: fallbackRefreshToken
        val expiresIn = json["expires_in"]?.jsonPrimitive?.longOrNull ?: 3600L

        val session = existingSession?.copy() ?: KbffSession(UUID.randomUUID().toString())

        return session.copy(
            accessToken = accessToken,
            idToken = idToken,
            refreshToken = refreshToken,
            expiresAt = System.currentTimeMillis() + (expiresIn * 1000),
            claims = claims
        )
    }

    suspend fun getUserInfoClaims(
        accessToken: String,
        expectedSubject: String? = null
    ): Either<OidcFlowError, List<KbffClaim>> {
        val metadata = when (val metadataResult = getProviderMetadata()) {
            is Either.Left -> return metadataResult.value.left()
            is Either.Right -> metadataResult.value
        }
        val userInfoUrl = metadata.userInfoEndpointURI?.toString() ?: return emptyList<KbffClaim>().right()

        logger.debug("Fetching OIDC UserInfo claims")

        return try {
            val response = oidcHttpClient.get(userInfoUrl) {
                timeout {
                    connectTimeoutMillis = configuration.oidc.connectTimeoutMillis
                    socketTimeoutMillis = configuration.oidc.socketTimeoutMillis
                }
                bearerAuth(accessToken)
            }

            if (response.status != HttpStatusCode.OK) {
                logger.warn("User info request failed with status {}", response.status)
                return NetworkError("UserInfo endpoint returned a non-success status").left()
            }

            val body = readBodyBounded(response)
            val json = when (val parsed = parseJson(body)) {
                is Either.Left -> return parsed.value.left()
                is Either.Right -> parsed.value
            }
            val userInfoSubject = json["sub"]?.jsonPrimitive?.contentOrNull?.takeIf(String::isNotBlank)
                ?: return ValidationError("UserInfo response did not contain a subject").left()
            if (expectedSubject != null && userInfoSubject != expectedSubject) {
                return ValidationError("UserInfo subject did not match the validated ID token").left()
            }

            json.entries.flatMap { (key, element) ->
                when (element) {
                    is JsonArray -> element.mapNotNull { item ->
                        (item as? JsonPrimitive)?.contentOrNull?.let { KbffClaim(key, it) }
                    }
                    is JsonPrimitive -> listOf(KbffClaim(key, element.content))
                    else -> emptyList()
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
        requireNonce: Boolean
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
            val validator = IDTokenValidator(
                metadata.issuer,
                ClientID(configuration.oidc.clientId),
                JWSAlgorithm.RS256,
                jwkSetUri.toURL(),
                createJwksResourceRetriever()
            )
            val signedJwt = SignedJWT.parse(idToken)
            val validationNonce = nonce?.takeIf(String::isNotBlank)
                ?.takeIf { requireNonce }
                ?.let(::Nonce)
            val claims = validator.validate(signedJwt, validationNonce)
            if (!requireNonce && claims.getStringClaim("nonce")?.let { !constantTimeEquals(nonce, it) } == true) {
                return ValidationError("Refreshed ID token nonce did not match the original nonce").left()
            }
            claims.toJSONObject().entries.flatMap { (key, value) ->
                when (value) {
                    is Iterable<*> -> value.map { KbffClaim(key, it?.toString() ?: "") }
                    else -> listOf(KbffClaim(key, value?.toString() ?: ""))
                }
            }.right()
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (e: Exception) {
            logger.warn("Failed to validate ID token: {}", e::class.simpleName)
            ValidationError("Failed to validate ID token").left()
        }
    }

    private suspend fun getProviderMetadata(): Either<OidcFlowError, OIDCProviderMetadata> {
        val now = System.currentTimeMillis()
        metadataCache?.takeIf { now - it.fetchedAt <= metadataTtlMillis }?.let { return it.metadata.right() }

        return metadataMutex.withLock {
            val lockedNow = System.currentTimeMillis()
            metadataCache?.takeIf { lockedNow - it.fetchedAt <= metadataTtlMillis }?.let { return@withLock it.metadata.right() }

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
        val response = oidcHttpClient.get(discoveryUri) {
            timeout {
                connectTimeoutMillis = configuration.oidc.connectTimeoutMillis
                socketTimeoutMillis = configuration.oidc.socketTimeoutMillis
            }
        }
        if (response.status != HttpStatusCode.OK) {
            throw IOException("OIDC discovery returned a non-success status")
        }
        val body = readBodyBounded(response)
        if (body.isBlank()) throw ParseException("OIDC metadata response was empty")
        return OIDCProviderMetadata.parse(body)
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
            oidcHttpClient.post(tokenUrl) {
                timeout {
                    connectTimeoutMillis = oidc.connectTimeoutMillis
                    socketTimeoutMillis = oidc.socketTimeoutMillis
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
            }
        } catch (_: java.io.IOException) {
            logger.warn("OIDC token endpoint request failed due to a network error")
            return NetworkError("Token request network failure").left()
        }

        val body = try {
            readBodyBounded(response)
        } catch (_: IOException) {
            logger.warn("OIDC token response exceeded size limit or failed to read")
            return InvalidTokenResponseError("Token response could not be read safely").left()
        }
        val tokenResponse = try {
            TokenResponse.parse(HTTPResponse(response.status.value).apply {
                setHeader(
                    HttpHeaders.ContentType,
                    response.headers[HttpHeaders.ContentType] ?: ContentType.Application.Json.toString()
                )
                setBody(body)
            })
        } catch (_: ParseException) {
            logger.warn("Failed to parse OIDC token response")
            return ParseValidationError("Failed to parse token response").left()
        }

        return (tokenResponse to body).right()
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
            val response = oidcHttpClient.post(pushedAuthorizationRequestEndpoint.toString()) {
                timeout {
                    connectTimeoutMillis = oidc.connectTimeoutMillis
                    socketTimeoutMillis = oidc.socketTimeoutMillis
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
            }

            if (!response.status.isSuccess()) {
                logger.warn("PAR endpoint returned non-success status: {}", response.status)
                return NetworkError("PAR endpoint returned a non-success status").left()
            }

            val body = readBodyBounded(response)
            val json = when (val parsed = parseJson(body)) {
                is Either.Left -> return parsed.value.left()
                is Either.Right -> parsed.value
            }
            val requestUri = json["request_uri"]?.jsonPrimitive?.contentOrNull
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

        val oidc = configuration.oidc
        val connection = url.openConnection() as? HttpURLConnection
            ?: throw IOException("Unsupported JWKS connection type")
        if (connection is HttpsURLConnection && customSslSocketFactory != null) {
            connection.sslSocketFactory = customSslSocketFactory
        }
        connection.instanceFollowRedirects = false
        connection.connectTimeout = clampTimeoutMillis(oidc.connectTimeoutMillis)
        connection.readTimeout = clampTimeoutMillis(oidc.socketTimeoutMillis)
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

    private fun isTrustedEndpoint(endpoint: URI): Boolean {
        if (endpoint.rawUserInfo != null || endpoint.rawFragment != null) return false
        if (!isAllowedEndpointScheme(endpoint)) return false
        val endpointOrigin = normalizedOrigin(endpoint) ?: return false
        return endpointOrigin in configuredTrustedOrigins()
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

    private fun String.isLoopbackHost(): Boolean = this == "localhost" || this == "127.0.0.1" || this == "::1"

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
        private const val DEFAULT_READ_BUFFER_SIZE = 8192

        fun clampTimeoutMillis(millis: Long): Int =
            millis.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
    }

    private enum class TokenAuthMethod {
        NONE,
        CLIENT_SECRET_POST,
        CLIENT_SECRET_BASIC
    }

}
