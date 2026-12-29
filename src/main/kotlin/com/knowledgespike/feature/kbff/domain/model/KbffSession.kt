package com.knowledgespike.feature.kbff.domain.model

import kotlinx.serialization.Serializable

@Serializable
data class KbffClaim(
    val type: String,
    val value: String,
    val valueType: String? = null
)

@Serializable
data class KbffSession(
    val sessionId: String,
    val accessToken: String? = null,
    val idToken: String? = null,
    val refreshToken: String? = null,
    val expiresAt: Long? = null,
    val createdAt: Long? = null,
    val lastAccessedAt: Long? = null,
    val codeVerifier: String? = null,
    val state: String? = null,
    val nonce: String? = null,
    val returnUrl: String? = null,
    val csrfToken: String? = null,
    val claims: List<KbffClaim> = emptyList(),
    val userInfoClaims: List<KbffClaim> = emptyList()
) {
    override fun toString(): String =
        "KbffSession(expiresAt=$expiresAt, createdAt=$createdAt, lastAccessedAt=$lastAccessedAt, " +
            "claimsCount=${claims.size}, userInfoClaimsCount=${userInfoClaims.size})"

    companion object {
        const val IDLE_TIMEOUT_MILLIS = 30 * 60 * 1000L
        const val ABSOLUTE_TIMEOUT_MILLIS = 8 * 60 * 60 * 1000L
        const val CLOCK_SKEW_TOLERANCE_MILLIS = 5_000L
    }
}

fun KbffSession.hasValidSessionId(): Boolean = sessionId.isNotBlank()

fun KbffSession.isExpired(nowMillis: Long = System.currentTimeMillis()): Boolean {
    if (!hasValidSessionId()) return true
    val createdAt = createdAt ?: return true
    val lastAccessedAt = lastAccessedAt ?: return true
    val skew = KbffSession.CLOCK_SKEW_TOLERANCE_MILLIS
    return createdAt - nowMillis > skew ||
        lastAccessedAt - nowMillis > skew ||
        createdAt - lastAccessedAt > skew ||
        nowMillis - createdAt >= KbffSession.ABSOLUTE_TIMEOUT_MILLIS ||
        nowMillis - lastAccessedAt >= KbffSession.IDLE_TIMEOUT_MILLIS
}
