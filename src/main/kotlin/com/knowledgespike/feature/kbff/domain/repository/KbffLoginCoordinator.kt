package com.knowledgespike.feature.kbff.domain.repository

/**
 * Coordinates browser-bound login transactions and session revocation.
 *
 * When [supportsDistributedCoordination] is true, every operation must be linearizable across all
 * application instances, and revocation state must survive process restarts for the full retention
 * period. [commit] must serialize its action with revocation and keep the committed session id
 * revocable before the action can persist or expose that session.
 */
interface KbffLoginCoordinator {
    val supportsDistributedCoordination: Boolean

    fun isTrackedActive(browserId: String): Boolean

    fun register(bindingId: String, browserId: String, parentSessionId: String? = null): Boolean

    fun rollback(bindingId: String)

    fun remove(bindingId: String)

    suspend fun revoke(bindingId: String): Set<String>

    suspend fun revokeBrowser(browserId: String): Set<String>

    suspend fun revokeParent(sessionId: String): Set<String>

    suspend fun commit(bindingId: String, sessionId: String, action: suspend () -> Unit): Boolean
}