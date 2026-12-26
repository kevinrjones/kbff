package com.knowledgespike.feature.kbff.data.repository

import arrow.core.Either
import arrow.core.left
import arrow.core.right
import com.knowledgespike.feature.kbff.domain.model.KbffError
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.SessionError
import com.knowledgespike.feature.kbff.domain.repository.KbffSessionStorage
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap

class SessionCapacityExceededException(message: String) : IllegalStateException(message)

class InMemoryKbffSessionStorage(
    private val maxSessions: Int = DEFAULT_MAX_SESSIONS,
    private val maxSessionBytes: Int = DEFAULT_MAX_SESSION_BYTES,
    private val idleTimeoutMillis: Long = KbffSession.IDLE_TIMEOUT_MILLIS,
    private val absoluteTimeoutMillis: Long = KbffSession.ABSOLUTE_TIMEOUT_MILLIS,
    private val clockMillis: () -> Long = System::currentTimeMillis
) : KbffSessionStorage {
    private data class StoredSession(
        val value: String,
        val createdAt: Long,
        val lastAccessedAt: Long
    ) {
        fun isExpired(now: Long, idleTimeoutMillis: Long, absoluteTimeoutMillis: Long): Boolean =
            now < createdAt || now < lastAccessedAt ||
                now - createdAt >= absoluteTimeoutMillis ||
                now - lastAccessedAt >= idleTimeoutMillis
    }

    private val sessions = ConcurrentHashMap<String, StoredSession>()
    private val writeLock = Any()

    init {
        require(maxSessions > 0) { "maxSessions must be positive" }
        require(maxSessionBytes > 0) { "maxSessionBytes must be positive" }
        require(idleTimeoutMillis > 0) { "idleTimeoutMillis must be positive" }
        require(absoluteTimeoutMillis > 0) { "absoluteTimeoutMillis must be positive" }
    }

    override suspend fun invalidate(id: String) {
        sessions.remove(id)
    }

    override suspend fun read(id: String): String {
        return readSession(id).fold(
            ifLeft = { throw NoSuchElementException(it.message) },
            ifRight = { it }
        )
    }

    override suspend fun readSession(id: String): Either<KbffError, String> {
        val now = clockMillis()
        val session = sessions.computeIfPresent(id) { _, stored ->
            if (stored.isExpired(now, idleTimeoutMillis, absoluteTimeoutMillis)) {
                null
            } else {
                stored.copy(lastAccessedAt = now)
            }
        }
        return session?.value?.right() ?: SessionError("Session expired or not found").left()
    }

    override suspend fun consume(id: String): Either<KbffError, String> = synchronized(writeLock) {
        val now = clockMillis()
        val session = sessions.remove(id)
            ?: return@synchronized SessionError("Session expired or not found").left()
        if (session.isExpired(now, idleTimeoutMillis, absoluteTimeoutMillis)) {
            SessionError("Session expired or not found").left()
        } else {
            session.value.right()
        }
    }

    override suspend fun write(id: String, value: String) {
        require(value.length <= maxSessionBytes) {
            "Serialized session exceeds the configured size limit"
        }
        require(value.toByteArray(StandardCharsets.UTF_8).size <= maxSessionBytes) {
            "Serialized session exceeds the configured size limit"
        }
        val now = clockMillis()
        synchronized(writeLock) {
            val existing = sessions[id]
            if (existing == null && sessions.size >= maxSessions) {
                sessions.entries.removeIf { (_, stored) ->
                    stored.isExpired(now, idleTimeoutMillis, absoluteTimeoutMillis)
                }
            }
            if (existing == null && sessions.size >= maxSessions) {
                throw SessionCapacityExceededException("In-memory session capacity has been reached")
            }
            sessions[id] = StoredSession(
                value = value,
                createdAt = existing?.createdAt ?: now,
                lastAccessedAt = now
            )
        }
    }

    private companion object {
        const val DEFAULT_MAX_SESSIONS = 2_000
        const val DEFAULT_MAX_SESSION_BYTES = 32 * 1024
    }
}
