package com.knowledgespike.feature.kbff.domain.repository

import arrow.core.Either
import arrow.core.left
import com.knowledgespike.feature.kbff.domain.model.KbffError
import com.knowledgespike.feature.kbff.domain.model.SessionError
import io.ktor.server.sessions.*

interface KbffSessionStorage : SessionStorage {
    override suspend fun read(id: String): String

    /**
     * Writes must not recreate an identifier after [invalidate] has revoked it. A storage adapter
     * must enforce this across concurrent requests and, when shared, across all application instances.
     */
    override suspend fun write(id: String, value: String)

    /**
     * Revokes [id] so a delayed write from a concurrent request cannot make the identifier valid again.
     */
    override suspend fun invalidate(id: String)

    /**
     * An idiomatic functional read that returns Either
     */
    suspend fun readSession(id: String): Either<KbffError, String>

    /** Atomically reads and removes a one-time server-side transaction. */
    suspend fun consume(id: String): Either<KbffError, String> =
        SessionError("Atomic session consumption is not supported by this store").left()
}

/**
 * Opt-in primitives for coordinating a refresh. This is not sufficient by itself to make a
 * Ktor session installation safe: every session mutation, including response-time Ktor and host
 * writes, must be guarded by the same authoritative store. Shared deployments also require
 * linearizable, durable state and revocation across instances and restarts.
 *
 * A claim is made before contacting the provider. It must not be released for retry after an
 * uncertain provider outcome, cancellation, process failure, or an expired lease. A successful
 * claim returns the authoritative value; callers must validate it again before using its token.
 * The caller must commit or conditionally invalidate the claim, and fail closed on errors.
 * Implementations must prevent unversioned writes from overwriting claimed or committed state.
 *
 * All operations and revocation must be linearizable with ordinary reads and writes. Session
 * generations must change on every value mutation and must not be reused for a different state.
 * A claim must succeed for at most one caller for the expected refresh generation. While claimed,
 * ordinary refresh snapshots and conditional updates are unavailable. A separate claimed-session
 * snapshot may be read only to validate non-token request metadata (such as logout or CSRF) or to
 * detect an active claim; it must never be used to reuse a refresh token. Commit and conditional
 * invalidation must affect only the matching live claim;
 * a stale claim must never overwrite or invalidate a later session state.
 * A conditional update must also prevent older unversioned writes from overwriting its result.
 * Null or false means no operation was performed, not permission to retry a provider request.
 * Session generations change on ordinary updates; refresh generations change only on a successful
 * refresh commit. The integration must preserve the refresh token on ordinary updates and verify
 * the provider's rotation semantics before committing: opaque serialized values cannot establish
 * that a replacement refresh token is different or safe to reuse.
 */
interface KbffRefreshSessionStorage : KbffSessionStorage {
    suspend fun readRefreshSnapshot(id: String): KbffRefreshSnapshot?

    /**
     * Reads serialized session data for non-token request validation (such as logout or CSRF)
     * while its refresh claim is active. Callers must not extract or reuse its refresh token.
     */
    suspend fun readClaimedSessionSnapshot(id: String): KbffClaimedSessionSnapshot?

    /** Revokes a session only if its active refresh claim still matches [snapshot]. */
    suspend fun invalidateClaimedSession(id: String, snapshot: KbffClaimedSessionSnapshot): Boolean

    suspend fun updateRefreshSnapshot(id: String, generation: String, value: String): Boolean

    suspend fun claimRefresh(id: String, generation: String, refreshGeneration: String): KbffRefreshClaim?

    suspend fun commitRefresh(id: String, claim: KbffRefreshClaim, value: String): Boolean

    suspend fun invalidateRefresh(id: String, claim: KbffRefreshClaim): Boolean
}

data class KbffRefreshSnapshot(
    val generation: String,
    val refreshGeneration: String,
    val value: String,
    val conditionalUpdateRequired: Boolean = true
) {
    override fun toString(): String = "KbffRefreshSnapshot(redacted)"
}

data class KbffClaimedSessionSnapshot(val generation: String, val claimId: String, val value: String) {
    override fun toString(): String = "KbffClaimedSessionSnapshot(redacted)"
}

data class KbffRefreshClaim(val claimId: String, val value: String) {
    override fun toString(): String = "KbffRefreshClaim(redacted)"
}
