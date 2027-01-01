package com.knowledgespike.feature.kbff.data.repository

import arrow.core.Either
import arrow.core.left
import arrow.core.right
import com.knowledgespike.feature.kbff.domain.model.KbffError
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.SessionError
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshClaim
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSessionStorage
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshSnapshot
import com.knowledgespike.feature.kbff.domain.repository.KbffClaimedSessionSnapshot
import com.knowledgespike.feature.kbff.domain.util.constantTimeEquals
import java.nio.charset.StandardCharsets
import java.util.UUID

class SessionCapacityExceededException(message: String) : IllegalStateException(message)

/**
 * Process-local storage for development, tests, and explicitly opted-in single-process production.
 * Claims do not survive restart. Revocation tombstones are retained for the longer of the configured
 * retention and absolute session lifetime; once their capacity is reached, new session writes and
 * additional revocations fail closed. The refresh primitives are not integrated with Ktor session
 * writes and do not make this store suitable for shared deployments.
 */
class InMemoryKbffSessionStorage(
    private val maxSessions: Int = DEFAULT_MAX_SESSIONS,
    private val maxSessionBytes: Int = DEFAULT_MAX_SESSION_BYTES,
    private val idleTimeoutMillis: Long = KbffSession.IDLE_TIMEOUT_MILLIS,
    private val absoluteTimeoutMillis: Long = KbffSession.ABSOLUTE_TIMEOUT_MILLIS,
    private val trackRevokedSessionIds: Boolean = true,
    private val clockMillis: () -> Long = System::currentTimeMillis,
    private val maxRevokedSessionIds: Int = maxOf(maxSessions * 4, DEFAULT_MAX_REVOKED_SESSION_IDS),
    private val revocationRetentionMillis: Long = DEFAULT_REVOCATION_RETENTION_MILLIS
) : KbffRefreshSessionStorage {
    internal val isRevocationTrackingEnabled: Boolean = trackRevokedSessionIds

    private data class StoredSession(
        val value: String,
        val createdAt: Long,
        val lastAccessedAt: Long,
        val generation: String = UUID.randomUUID().toString(),
        val refreshGeneration: String = UUID.randomUUID().toString(),
        val protected: Boolean = false,
        val claimId: String? = null
    ) {
        fun isExpired(now: Long, idleTimeoutMillis: Long, absoluteTimeoutMillis: Long): Boolean {
            val skew = KbffSession.CLOCK_SKEW_TOLERANCE_MILLIS
            return createdAt - now > skew || lastAccessedAt - now > skew ||
                now - createdAt >= absoluteTimeoutMillis ||
                now - lastAccessedAt >= idleTimeoutMillis
        }
    }

    private val sessions = mutableMapOf<String, StoredSession>()
    private val writeLock = Any()
    private val revokedSessionIds = LinkedHashMap<String, Long>()

    init {
        require(maxSessions > 0) { "maxSessions must be positive" }
        require(maxSessionBytes > 0) { "maxSessionBytes must be positive" }
        require(idleTimeoutMillis > 0) { "idleTimeoutMillis must be positive" }
        require(absoluteTimeoutMillis > 0) { "absoluteTimeoutMillis must be positive" }
        require(maxRevokedSessionIds > 0) { "maxRevokedSessionIds must be positive" }
        require(revocationRetentionMillis > 0) { "revocationRetentionMillis must be positive" }
    }

    override suspend fun invalidate(id: String) = synchronized(writeLock) {
        revoke(id)
    }

    private fun revoke(id: String, now: Long = clockMillis()) {
        if (!trackRevokedSessionIds || id.isBlank()) {
            sessions.remove(id)
            return
        }
        pruneRevokedSessionIds(now)
        if (id !in revokedSessionIds && revokedSessionIds.size >= maxRevokedSessionIds) {
            throw SessionCapacityExceededException("In-memory session revocation capacity has been reached")
        }
        sessions.remove(id)
        revokedSessionIds[id] = now
    }

    override suspend fun read(id: String): String {
        return readSession(id).fold(
            ifLeft = { throw NoSuchElementException(it.message) },
            ifRight = { it }
        )
    }

    override suspend fun readSession(id: String): Either<KbffError, String> = synchronized(writeLock) {
        val now = clockMillis()
        val session = activeSession(id, now)
            ?: return@synchronized SessionError("Session expired or not found").left()
        if (session.claimId != null) return@synchronized SessionError("Session refresh in progress").left()
        sessions[id] = session.copy(lastAccessedAt = now)
        session.value.right()
    }

    override suspend fun consume(id: String): Either<KbffError, String> = synchronized(writeLock) {
        val now = clockMillis()
        val session = sessions[id]
            ?: return@synchronized SessionError("Session expired or not found").left()
        if (session.protected) return@synchronized SessionError("Conditional session update required").left()
        sessions.remove(id)
        if (session.isExpired(now, idleTimeoutMillis, absoluteTimeoutMillis)) {
            SessionError("Session expired or not found").left()
        } else {
            session.value.right()
        }
    }

    override suspend fun write(id: String, value: String) {
        validateSize(value)
        synchronized(writeLock) {
            val now = clockMillis()
            pruneRevokedSessionIds(now)
            val existing = activeSession(id, now)
            if (existing?.protected == true) {
                if (existing.claimId == null && constantTimeEquals(existing.value, value)) {
                    return@synchronized
                }
                throw IllegalStateException("Conditional session update required")
            }
            if (id in revokedSessionIds) {
                throw IllegalStateException("Invalidated session identifiers cannot be recreated")
            }
            if (trackRevokedSessionIds && existing == null && revokedSessionIds.size >= maxRevokedSessionIds) {
                throw SessionCapacityExceededException("In-memory session revocation capacity has been reached")
            }
            if (existing == null && sessions.size >= maxSessions) {
                sessions.keys.toList().forEach { activeSession(it, now) }
            }
            if (existing == null && sessions.size >= maxSessions) {
                throw SessionCapacityExceededException("In-memory session capacity has been reached")
            }
            sessions[id] = StoredSession(
                value = value,
                createdAt = existing?.createdAt ?: now,
                lastAccessedAt = now,
                refreshGeneration = existing?.refreshGeneration ?: UUID.randomUUID().toString()
            )
        }
    }

    override suspend fun readRefreshSnapshot(id: String): KbffRefreshSnapshot? = synchronized(writeLock) {
        val session = activeSession(id, clockMillis()) ?: return@synchronized null
        if (session.claimId != null) return@synchronized null
        KbffRefreshSnapshot(
            generation = session.generation,
            refreshGeneration = session.refreshGeneration,
            value = session.value,
            conditionalUpdateRequired = session.protected
        )
    }

    override suspend fun readClaimedSessionSnapshot(id: String): KbffClaimedSessionSnapshot? = synchronized(writeLock) {
        val session = activeSession(id, clockMillis()) ?: return@synchronized null
        val claimId = session.claimId ?: return@synchronized null
        KbffClaimedSessionSnapshot(session.generation, claimId, session.value)
    }

    override suspend fun invalidateClaimedSession(id: String, snapshot: KbffClaimedSessionSnapshot): Boolean = synchronized(writeLock) {
        if (!trackRevokedSessionIds) return@synchronized false
        val now = clockMillis()
        val session = activeSession(id, now) ?: return@synchronized false
        if (
            session.generation != snapshot.generation || session.claimId != snapshot.claimId ||
            session.value != snapshot.value
        ) {
            return@synchronized false
        }
        revoke(id, now)
        true
    }

    override suspend fun updateRefreshSnapshot(id: String, generation: String, value: String): Boolean {
        validateSize(value)
        return synchronized(writeLock) {
            if (!trackRevokedSessionIds) return@synchronized false
            val session = activeSession(id, clockMillis()) ?: return@synchronized false
            if (session.generation != generation || session.claimId != null) return@synchronized false
            sessions[id] = session.copy(value = value, generation = UUID.randomUUID().toString(), protected = true)
            true
        }
    }

    override suspend fun claimRefresh(
        id: String,
        generation: String,
        refreshGeneration: String
    ): KbffRefreshClaim? = synchronized(writeLock) {
        if (!trackRevokedSessionIds) return@synchronized null
        val session = activeSession(id, clockMillis()) ?: return@synchronized null
        if (session.generation != generation || session.refreshGeneration != refreshGeneration || session.claimId != null) {
            return@synchronized null
        }
        val claimId = UUID.randomUUID().toString()
        sessions[id] = session.copy(protected = true, claimId = claimId)
        KbffRefreshClaim(claimId, session.value)
    }

    override suspend fun commitRefresh(id: String, claim: KbffRefreshClaim, value: String): Boolean {
        validateSize(value)
        return synchronized(writeLock) {
            val now = clockMillis()
            val session = activeSession(id, now) ?: return@synchronized false
            if (session.claimId != claim.claimId) return@synchronized false
            sessions[id] = session.copy(
                value = value,
                generation = UUID.randomUUID().toString(),
                refreshGeneration = UUID.randomUUID().toString(),
                lastAccessedAt = now,
                claimId = null
            )
            true
        }
    }

    override suspend fun invalidateRefresh(id: String, claim: KbffRefreshClaim): Boolean = synchronized(writeLock) {
        val now = clockMillis()
        val session = activeSession(id, now) ?: return@synchronized false
        if (session.claimId != claim.claimId) return@synchronized false
        revoke(id, now)
        true
    }

    private fun activeSession(id: String, now: Long): StoredSession? {
        val session = sessions[id] ?: return null
        if (!session.isExpired(now, idleTimeoutMillis, absoluteTimeoutMillis)) return session
        if (session.protected) revoke(id, now) else sessions.remove(id)
        return null
    }

    private fun pruneRevokedSessionIds(now: Long) {
        val retentionMillis = maxOf(revocationRetentionMillis, absoluteTimeoutMillis)
        revokedSessionIds.entries.removeIf { (_, revokedAt) ->
            now >= revokedAt && now - revokedAt >= retentionMillis
        }
    }

    private fun validateSize(value: String) {
        require(value.length <= maxSessionBytes) {
            "Serialized session exceeds the configured size limit"
        }
        require(value.toByteArray(StandardCharsets.UTF_8).size <= maxSessionBytes) {
            "Serialized session exceeds the configured size limit"
        }
    }

    private companion object {
        const val DEFAULT_MAX_SESSIONS = 2_000
        const val DEFAULT_MAX_SESSION_BYTES = 32 * 1024
        const val DEFAULT_MAX_REVOKED_SESSION_IDS = 10_000
        const val DEFAULT_REVOCATION_RETENTION_MILLIS = 5 * 60 * 1_000L
    }
}
