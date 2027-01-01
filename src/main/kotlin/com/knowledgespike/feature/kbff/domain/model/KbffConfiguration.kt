package com.knowledgespike.feature.kbff.domain.model

import com.knowledgespike.feature.kbff.domain.util.loadCombinedTrustManager
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import org.slf4j.LoggerFactory
import java.net.URI
import java.util.Locale

internal object RedactingSecretSerializer : KSerializer<String> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("RedactedSecret", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: String) {
        encoder.encodeString(if (value.isEmpty()) "" else "****")
    }

    override fun deserialize(decoder: Decoder): String = decoder.decodeString()
}

private val logger = LoggerFactory.getLogger("com.knowledgespike.feature.kbff.domain.model.Configuration")

@Serializable
enum class OidcClientAuthenticationMethod {
    CLIENT_SECRET_BASIC,
    CLIENT_SECRET_POST,
    NONE
}

@Serializable
data class OidcConfiguration(
    val authority: String = "",
    val discoveryUrl: String = "",
    val clientId: String = "",
    @Serializable(with = RedactingSecretSerializer::class)
    val clientSecret: String = "",
    val scopes: List<String> = listOf("openid", "profile"),
    val redirectUri: String = "",
    val postLogoutRedirectUri: String = "",
    val includeIdTokenHintInLogout: Boolean = false,
    @Deprecated("sslTrustAll is unsupported and always fails validation; configure oidc.sslCertificatePath on a dedicated OIDC HttpClient instead.")
    val sslTrustAll: Boolean = false,
    val sslCertificatePath: String? = null,
    val connectTimeoutMillis: Long = 5000L,
    val socketTimeoutMillis: Long = 5000L,
    val requestTimeoutMillis: Long = 10_000L,
    val allowedEndpointOrigins: List<String> = emptyList(),
    val clientAuthenticationMethod: OidcClientAuthenticationMethod = OidcClientAuthenticationMethod.CLIENT_SECRET_BASIC,
    val trustedIdTokenAudiences: List<String> = emptyList()
) {
    @Suppress("DEPRECATION")
    override fun toString(): String {
        return "OidcConfiguration(authority='$authority', discoveryUrl='$discoveryUrl', clientId='$clientId', clientSecret='****', scopes=$scopes, redirectUri='$redirectUri', postLogoutRedirectUri='$postLogoutRedirectUri', includeIdTokenHintInLogout=$includeIdTokenHintInLogout, sslTrustAll=$sslTrustAll, sslCertificatePath=$sslCertificatePath, connectTimeoutMillis=$connectTimeoutMillis, socketTimeoutMillis=$socketTimeoutMillis, requestTimeoutMillis=$requestTimeoutMillis, allowedEndpointOrigins=$allowedEndpointOrigins, clientAuthenticationMethod=$clientAuthenticationMethod, trustedIdTokenAudiences=$trustedIdTokenAudiences)"
    }
}

private val ALLOWED_FRAME_OPTIONS = setOf("DENY", "SAMEORIGIN")

@Serializable
data class SecurityConfiguration(
    val enableCsrf: Boolean = true,
    val csrfHeaderName: String = "X-CSRF",
    val hsts: Boolean = true,
    val hstsIncludeSubdomains: Boolean = true,
    val csp: String = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self';",
    val frameOptions: String = "DENY",
    val contentTypeOptions: String = "nosniff",
    val permissionsPolicy: String? = null,
    val exposedClaims: List<String> = listOf(
        "sub",
        "name",
        "given_name",
        "family_name",
        "email",
        "email_verified",
        "preferred_username",
        "role",
        "roles"
    ),
    val enableProxyFetchMetadataProtection: Boolean = true
) {
    fun validate() {
        require(csrfHeaderName.isNotBlank() && KbffConfiguration.HTTP_TOKEN_REGEX.matches(csrfHeaderName)) {
            "security.csrfHeaderName must be a valid non-blank HTTP header name"
        }
        require(csp.none(Char::isISOControl)) {
            "security.csp must not contain control characters"
        }
        require(frameOptions.none(Char::isISOControl)) {
            "security.frameOptions must not contain control characters"
        }
        require(frameOptions.isEmpty() || frameOptions.uppercase(Locale.ROOT) in ALLOWED_FRAME_OPTIONS) {
            "security.frameOptions must be 'DENY', 'SAMEORIGIN', or empty"
        }
        require(contentTypeOptions.none(Char::isISOControl)) {
            "security.contentTypeOptions must not contain control characters"
        }
        require(contentTypeOptions.isEmpty() || contentTypeOptions.equals("nosniff", ignoreCase = true)) {
            "security.contentTypeOptions must be 'nosniff' or empty"
        }
        require(permissionsPolicy == null || permissionsPolicy.none(Char::isISOControl)) {
            "security.permissionsPolicy must not contain control characters"
        }
    }
}

@Serializable
data class ProxyEndpoint(
    val path: String,
    val targetUrl: String,
    val safeMethods: Set<String> = setOf("GET", "HEAD"),
    val allowedMethods: Set<String> = setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
) {
    init {
        require(safeMethods.all { it in setOf("GET", "HEAD", "OPTIONS") }) {
            "safeMethods may only contain GET, HEAD, or OPTIONS"
        }
        require(allowedMethods.all { it in setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS") }) {
            "allowedMethods contains an unsupported or unsafe method"
        }
        require(safeMethods.all { it in allowedMethods }) {
            "safeMethods must be included in allowedMethods"
        }
    }
}

@Serializable
data class ProxyConfiguration(
    val endpoints: List<ProxyEndpoint> = emptyList(),
    val maxResponseBytes: Long = 25L * 1024 * 1024,
    val maxRequestBytes: Long = 1024L * 1024,
    val requestTimeoutMillis: Long = 30_000,
    val maxConcurrentRequests: Int = 100,
    val maxConcurrentRequestsPerSession: Int = 10,
    val maxConcurrentRequestsPerPrincipal: Int = 20
) {
    init {
        require(maxResponseBytes > 0) { "maxResponseBytes must be positive" }
        require(maxRequestBytes in 1..Int.MAX_VALUE.toLong()) { "maxRequestBytes must be between 1 byte and ${Int.MAX_VALUE} bytes" }
        require(requestTimeoutMillis > 0) { "requestTimeoutMillis must be positive" }
        require(maxConcurrentRequests > 0) { "maxConcurrentRequests must be positive" }
        require(maxConcurrentRequestsPerSession > 0) { "maxConcurrentRequestsPerSession must be positive" }
        require(maxConcurrentRequestsPerPrincipal > 0) { "maxConcurrentRequestsPerPrincipal must be positive" }
    }
}

class OidcConfigurationBuilder {
    var authority: String = ""
    var discoveryUrl: String = ""
    var clientId: String = ""
    var clientSecret: String = ""
    var scopes: List<String> = listOf("openid", "profile")
    var redirectUri: String = ""
    var postLogoutRedirectUri: String = ""
    var includeIdTokenHintInLogout: Boolean = false
    @Deprecated("sslTrustAll is unsupported and always fails validation; configure oidc.sslCertificatePath on a dedicated OIDC HttpClient instead.")
    var sslTrustAll: Boolean = false
    var sslCertificatePath: String? = null
    var connectTimeoutMillis: Long = 5000L
    var socketTimeoutMillis: Long = 5000L
    var requestTimeoutMillis: Long = 10_000L
    var allowedEndpointOrigins: List<String> = emptyList()
    var clientAuthenticationMethod: OidcClientAuthenticationMethod = OidcClientAuthenticationMethod.CLIENT_SECRET_BASIC
    var trustedIdTokenAudiences: List<String> = emptyList()

    @Suppress("DEPRECATION")
    fun build() = OidcConfiguration(
        authority,
        discoveryUrl,
        clientId,
        clientSecret,
        scopes,
        redirectUri,
        postLogoutRedirectUri,
        includeIdTokenHintInLogout,
        sslTrustAll,
        sslCertificatePath,
        connectTimeoutMillis,
        socketTimeoutMillis,
        requestTimeoutMillis,
        allowedEndpointOrigins,
        clientAuthenticationMethod,
        trustedIdTokenAudiences
    )
}

class SecurityConfigurationBuilder {
    var enableCsrf: Boolean = true
    var csrfHeaderName: String = "X-CSRF"
    var hsts: Boolean = true
    var hstsIncludeSubdomains: Boolean = true
    var csp: String = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self';"
    var frameOptions: String = "DENY"
    var contentTypeOptions: String = "nosniff"
    var permissionsPolicy: String? = null
    var exposedClaims: List<String> = listOf(
        "sub",
        "name",
        "given_name",
        "family_name",
        "email",
        "email_verified",
        "preferred_username",
        "role",
        "roles"
    )
    var enableProxyFetchMetadataProtection: Boolean = true

    fun build() = SecurityConfiguration(
        enableCsrf,
        csrfHeaderName,
        hsts,
        hstsIncludeSubdomains,
        csp,
        frameOptions,
        contentTypeOptions,
        permissionsPolicy,
        exposedClaims,
        enableProxyFetchMetadataProtection
    )
}

class ProxyConfigurationBuilder {
    private val endpoints = mutableListOf<ProxyEndpoint>()
    var maxResponseBytes: Long = 25L * 1024 * 1024
    var maxRequestBytes: Long = 1024L * 1024
    var requestTimeoutMillis: Long = 30_000
    var maxConcurrentRequests: Int = 100
    var maxConcurrentRequestsPerSession: Int = 10
    var maxConcurrentRequestsPerPrincipal: Int = 20

    fun endpoint(
        path: String,
        targetUrl: String,
        safeMethods: Set<String> = setOf("GET", "HEAD"),
        allowedMethods: Set<String> = setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
    ) {
        endpoints.add(
            ProxyEndpoint(
                path,
                targetUrl,
                safeMethods.map { it.uppercase() }.toSet(),
                allowedMethods.map { it.uppercase() }.toSet()
            )
        )
    }

    fun build() = ProxyConfiguration(
        endpoints = endpoints.toList(),
        maxResponseBytes = maxResponseBytes,
        maxRequestBytes = maxRequestBytes,
        requestTimeoutMillis = requestTimeoutMillis,
        maxConcurrentRequests = maxConcurrentRequests,
        maxConcurrentRequestsPerSession = maxConcurrentRequestsPerSession,
        maxConcurrentRequestsPerPrincipal = maxConcurrentRequestsPerPrincipal
    )
}

@Serializable
class KbffConfiguration {
    var isProduction: Boolean = true
        private set
    var oidc = OidcConfiguration()
        private set
    var proxy = ProxyConfiguration()
        private set
    var security = SecurityConfiguration()
        private set

    @Synchronized
    fun oidc(block: OidcConfigurationBuilder.() -> Unit) {
        val builder = OidcConfigurationBuilder()
        builder.block()
        this.oidc = builder.build()
    }

    @Synchronized
    fun security(block: SecurityConfigurationBuilder.() -> Unit) {
        val builder = SecurityConfigurationBuilder()
        builder.block()
        this.security = builder.build()
        logger.debug("Security configuration built: {}", this.security)
    }

    @Synchronized
    fun proxy(block: ProxyConfigurationBuilder.() -> Unit) {
        val builder = ProxyConfigurationBuilder()
        builder.block()
        this.proxy = builder.build()
    }

    @Synchronized
    fun environment(isProduction: Boolean) {
        this.isProduction = isProduction
    }

    @Synchronized
    internal fun snapshot(): KbffConfiguration = KbffConfiguration().also {
        it.isProduction = isProduction
        it.oidc = oidc.copy(
            scopes = oidc.scopes.toList(),
            allowedEndpointOrigins = oidc.allowedEndpointOrigins.toList(),
            trustedIdTokenAudiences = oidc.trustedIdTokenAudiences.toList()
        )
        it.security = security.copy(exposedClaims = security.exposedClaims.toList())
        it.proxy = proxy.copy(endpoints = proxy.endpoints.map { endpoint ->
            endpoint.copy(safeMethods = endpoint.safeMethods.toSet(), allowedMethods = endpoint.allowedMethods.toSet())
        })
    }

    fun validate() {
        require(oidc.connectTimeoutMillis > 0) { "OIDC connectTimeoutMillis must be positive" }
        require(oidc.socketTimeoutMillis > 0) { "OIDC socketTimeoutMillis must be positive" }
        require(oidc.requestTimeoutMillis > 0) { "OIDC requestTimeoutMillis must be positive" }
        oidc.sslCertificatePath?.takeIf { it.isNotBlank() }?.let { certPath ->
            loadCombinedTrustManager(certPath)
        }
        @Suppress("DEPRECATION")
        if (oidc.sslTrustAll) {
            val message = if (isProduction) {
                "Security breach: sslTrustAll=true is strictly prohibited in production mode."
            } else {
                "sslTrustAll=true is unsupported and fails fast; configure oidc.sslCertificatePath on a dedicated OIDC HttpClient instead."
            }
            throw IllegalStateException(message)
        }
        if (!security.enableCsrf) {
            logger.warn("CSRF protection is disabled (security.enableCsrf=false). Keep CSRF enabled for browser sessions.")
        }
        security.validate()
        require("openid" in oidc.scopes) {
            "oidc.scopes must include 'openid'"
        }
        require(oidc.trustedIdTokenAudiences.all { it.isNotBlank() && it.none(Char::isISOControl) }) {
            "oidc.trustedIdTokenAudiences must contain only non-blank values without control characters"
        }
        require(oidc.trustedIdTokenAudiences.distinct().size == oidc.trustedIdTokenAudiences.size) {
            "oidc.trustedIdTokenAudiences must not contain duplicates"
        }
        require(oidc.clientId !in oidc.trustedIdTokenAudiences) {
            "oidc.trustedIdTokenAudiences must not repeat oidc.clientId"
        }
        if (oidc.authority.isNotBlank()) {
            val authorityUri = runCatching { URI.create(oidc.authority.trim()) }.getOrNull()
            require(authorityUri != null && authorityUri.rawQuery == null && authorityUri.rawFragment == null) {
                "oidc.authority must be a valid URI without query or fragment"
            }
        }
        val configuredCallbackPath = oidc.redirectUri.trim()
            .takeIf { it.isNotEmpty() }
            ?.let { raw -> runCatching { URI.create(raw).path }.getOrNull() }
            ?.removeSuffix("/")
            ?.takeIf { it.isNotEmpty() }
        proxy.endpoints.forEach { endpoint ->
            validateProxyEndpointPath(endpoint.path, configuredCallbackPath)
        }
        if (!isProduction) return

        if (oidc.authority.isBlank()) {
            throw IllegalStateException("OIDC authority must not be blank in production mode.")
        }
        if (oidc.clientId.isBlank()) {
            throw IllegalStateException("OIDC clientId must not be blank in production mode.")
        }
        if (oidc.redirectUri.isBlank()) {
            throw IllegalStateException("OIDC redirectUri must not be blank in production mode.")
        }
        if (oidc.clientAuthenticationMethod != OidcClientAuthenticationMethod.NONE && oidc.clientSecret.isBlank()) {
            throw IllegalStateException("OIDC clientSecret must not be blank when clientAuthenticationMethod is ${oidc.clientAuthenticationMethod}.")
        }

        listOf(
            "OIDC authority" to oidc.authority,
            "OIDC discovery URL" to oidc.discoveryUrl,
            "OIDC redirect URI" to oidc.redirectUri,
            "OIDC post-logout redirect URI" to oidc.postLogoutRedirectUri
        ).forEach { (name, value) ->
            if (value.isNotBlank()) requireHttpsUrl(value, name)
        }
        oidc.allowedEndpointOrigins.forEach { origin ->
            val uri = requireHttpsUrl(origin, "OIDC allowed endpoint origin")
            if (
                (!uri.rawPath.isNullOrEmpty() && uri.rawPath != "/") ||
                uri.rawQuery != null || uri.rawFragment != null
            ) {
                throw IllegalStateException("OIDC allowed endpoint entries must be origins without paths")
            }
        }
        proxy.endpoints.forEach { endpoint ->
            requireHttpsUrl(endpoint.targetUrl, "Proxy endpoint ${endpoint.path}")
        }
    }

    private fun validateProxyEndpointPath(path: String, configuredCallbackPath: String? = null) {
        require(path.startsWith("/")) { "Proxy endpoint path must start with '/': $path" }
        require(path != "/") { "Proxy endpoint path must not be root '/': $path" }
        require(!path.startsWith("//") && "//" !in path) { "Proxy endpoint path must not contain '//': $path" }
        require(path.none { it.isISOControl() || it.isWhitespace() }) { "Proxy endpoint path must not contain whitespace or control characters: $path" }
        require('\\' !in path && '%' !in path && ';' !in path && '?' !in path && '#' !in path) {
            "Proxy endpoint path contains disallowed characters: $path"
        }
        require(path.split('/').none { it == "." || it == ".." }) {
            "Proxy endpoint path must not contain dot segments: $path"
        }
        val normalized = path.removeSuffix("/")
        val reservedPrefixes = buildSet {
            add("/bff")
            add("/signin-oidc")
            if (configuredCallbackPath != null && configuredCallbackPath.startsWith("/")) {
                add(configuredCallbackPath)
            }
        }
        reservedPrefixes.forEach { reserved ->
            require(!normalized.equals(reserved, ignoreCase = true) && !normalized.startsWith("$reserved/", ignoreCase = true)) {
                "Proxy endpoint path '$path' conflicts with reserved authentication prefix '$reserved'"
            }
        }
    }

    private fun requireHttpsUrl(value: String, name: String): URI {
        val uri = runCatching { URI.create(value) }.getOrNull()
            ?: throw IllegalStateException("$name must be a valid HTTPS URL")
        if (
            !uri.scheme.equals("https", ignoreCase = true) || uri.host.isNullOrBlank() ||
            uri.rawUserInfo != null || uri.rawFragment != null
        ) {
            throw IllegalStateException("$name must use HTTPS and a valid host")
        }
        return uri
    }

    internal companion object {
        val HTTP_TOKEN_REGEX = Regex("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
    }
}
