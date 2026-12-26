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
