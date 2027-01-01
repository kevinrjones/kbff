package com.knowledgespike.feature.kbff.data.repository

import arrow.core.Either
import com.knowledgespike.feature.kbff.domain.model.KbffSession
import com.knowledgespike.feature.kbff.domain.model.isExpired
import com.knowledgespike.feature.kbff.domain.repository.KbffRefreshClaim
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class InMemoryKbffSessionStorageTest {
    @Test
    fun `only one independent caller can claim a session generation`(): Unit = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "old-token")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val start = CountDownLatch(1)

        val claims = coroutineScope {
            val callers = List(2) {
                async(Dispatchers.Default) {
                    start.await()
                    storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration)
                }
            }
            start.countDown()
            callers.awaitAll().filterNotNull()
        }

        assertEquals(1, claims.size)
        assertEquals("old-token", claims.single().value)
        assertTrue(storage.commitRefresh("session", claims.single(), "rotated-token"))
        assertEquals("rotated-token", storage.read("session"))
        assertFailsWith<IllegalStateException> { storage.write("session", "old-token") }
    }

    @Test
    fun `stale generations cannot claim or replace newer session data`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "first")
        val first = requireNotNull(storage.readRefreshSnapshot("session"))
        storage.write("session", "second")
        assertEquals(null, storage.claimRefresh("session", first.generation, first.refreshGeneration))
        assertTrue(!storage.updateRefreshSnapshot("session", first.generation, "stale"))

        val second = requireNotNull(storage.readRefreshSnapshot("session"))
        assertTrue(first.refreshGeneration == second.refreshGeneration)
        assertTrue(storage.updateRefreshSnapshot("session", second.generation, "third"))
        assertEquals(second.refreshGeneration, requireNotNull(storage.readRefreshSnapshot("session")).refreshGeneration)
        assertTrue(!storage.updateRefreshSnapshot("session", second.generation, "stale"))
        assertFailsWith<IllegalStateException> { storage.write("session", "stale") }
        assertEquals("third", storage.read("session"))
    }

    @Test
    fun `uncertain refresh stays claimed and conditional invalidation fails closed`(): Unit = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "one-time-token")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val claim = requireNotNull(storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))
        val otherClaim = KbffRefreshClaim("another-claim", "one-time-token")

        assertEquals(null, storage.readRefreshSnapshot("session"))
        assertEquals(null, storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))
        assertTrue(storage.readSession("session") is Either.Left<*>)
        assertTrue(storage.consume("session") is Either.Left<*>)
        assertFailsWith<IllegalStateException> { storage.write("session", "stale") }
        assertTrue(!storage.commitRefresh("session", otherClaim, "stale"))
        assertTrue(!storage.invalidateRefresh("session", otherClaim))
        assertTrue(storage.invalidateRefresh("session", claim))
        assertFailsWith<IllegalStateException> { storage.write("session", "stale") }
    }

    @Test
    fun `logout snapshot is available only for an active claim and revokes it atomically`(): Unit = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "serialized-session")
        val refreshSnapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        assertEquals(null, storage.readClaimedSessionSnapshot("session"))
        val claim = requireNotNull(
            storage.claimRefresh("session", refreshSnapshot.generation, refreshSnapshot.refreshGeneration)
        )
        val logoutSnapshot = requireNotNull(storage.readClaimedSessionSnapshot("session"))

        assertEquals(claim.claimId, logoutSnapshot.claimId)
        assertEquals("serialized-session", logoutSnapshot.value)
        assertTrue(storage.readSession("session") is Either.Left<*>)
        assertEquals(null, storage.readRefreshSnapshot("session"))
        assertTrue(storage.invalidateClaimedSession("session", logoutSnapshot))
        assertTrue(!storage.commitRefresh("session", claim, "rotated-session"))
        assertEquals(null, storage.readClaimedSessionSnapshot("session"))
        assertFailsWith<IllegalStateException> { storage.write("session", "stale-session") }
    }

    @Test
    fun `stale logout snapshot cannot revoke a committed refresh`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "first-session")
        val refreshSnapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val claim = requireNotNull(
            storage.claimRefresh("session", refreshSnapshot.generation, refreshSnapshot.refreshGeneration)
        )
        val logoutSnapshot = requireNotNull(storage.readClaimedSessionSnapshot("session"))

        assertTrue(storage.commitRefresh("session", claim, "committed-session"))

        assertTrue(!storage.invalidateClaimedSession("session", logoutSnapshot))
        assertEquals("committed-session", storage.read("session"))
    }

    @Test
    fun `logout prevents an in flight claim from committing`(): Unit = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "one-time-token")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val claim = requireNotNull(storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))

        storage.invalidate("session")
        assertTrue(!storage.commitRefresh("session", claim, "rotated-token"))
        assertTrue(!storage.invalidateRefresh("session", claim))
        assertFailsWith<IllegalStateException> { storage.write("session", "stale") }
    }

    @Test
    fun `old claims cannot change or revoke a later refresh generation`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "first-token")
        val firstSnapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val firstClaim = requireNotNull(storage.claimRefresh("session", firstSnapshot.generation, firstSnapshot.refreshGeneration))
        assertTrue(storage.commitRefresh("session", firstClaim, "second-token"))

        val secondSnapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        assertTrue(firstSnapshot.generation != secondSnapshot.generation)
        assertTrue(firstSnapshot.refreshGeneration != secondSnapshot.refreshGeneration)
        assertEquals(null, storage.claimRefresh("session", firstSnapshot.generation, firstSnapshot.refreshGeneration))
        assertEquals(null, storage.claimRefresh("session", secondSnapshot.generation, firstSnapshot.refreshGeneration))
        val secondClaim = requireNotNull(storage.claimRefresh("session", secondSnapshot.generation, secondSnapshot.refreshGeneration))
        assertEquals("second-token", secondClaim.value)
        assertTrue(!storage.commitRefresh("session", firstClaim, "old-token"))
        assertTrue(!storage.invalidateRefresh("session", firstClaim))
        assertTrue(!storage.updateRefreshSnapshot("session", secondSnapshot.generation, "stale"))
        assertTrue(storage.commitRefresh("session", secondClaim, "third-token"))
        assertEquals("third-token", storage.read("session"))
    }

    @Test
    fun `conditional operations are unavailable when revocation tracking is disabled`() = runBlocking {
        val storage = InMemoryKbffSessionStorage(trackRevokedSessionIds = false)
        storage.write("session", "old-token")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))

        assertEquals(null, storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))
        assertTrue(!storage.updateRefreshSnapshot("session", snapshot.generation, "new-token"))
        assertEquals("old-token", storage.read("session"))
    }

    @Test
    fun `independent coordinators cannot reuse a claimed token`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "one-time-token")
        val providerCalls = AtomicInteger()
        val entered = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        class Coordinator {
            suspend fun refresh(): Boolean {
                val snapshot = storage.readRefreshSnapshot("session") ?: return false
                val claim = storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration) ?: return false
                assertEquals("one-time-token", claim.value)
                providerCalls.incrementAndGet()
                entered.complete(Unit)
                finish.await()
                return storage.commitRefresh("session", claim, "rotated-token")
            }
        }

        val first = Coordinator()
        val second = Coordinator()
        val result = async { first.refresh() }
        entered.await()
        assertTrue(!second.refresh())
        finish.complete(Unit)
        assertTrue(result.await())
        assertEquals(1, providerCalls.get())
        assertEquals("rotated-token", requireNotNull(storage.readRefreshSnapshot("session")).value)
    }

    @Test
    fun `cancelled claimant cannot cause another use of the token`(): Unit = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("session", "one-time-token")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val entered = CompletableDeferred<Unit>()
        val request = async {
            requireNotNull(storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))
            entered.complete(Unit)
            awaitCancellation()
        }
        entered.await()
        request.cancelAndJoin()

        assertEquals(null, storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))
        assertEquals(null, storage.readRefreshSnapshot("session"))
        assertFailsWith<IllegalStateException> { storage.write("session", "one-time-token") }
    }

    @Test
    fun `expired claimed sessions reject delayed writes and commits`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(idleTimeoutMillis = 10, clockMillis = now::get)
        storage.write("session", "one-time-token")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val claim = requireNotNull(storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))

        now.set(1_011)
        assertTrue(!storage.commitRefresh("session", claim, "rotated-token"))
        assertFailsWith<IllegalStateException> { storage.write("session", "one-time-token") }
        assertTrue(storage.readSession("session") is Either.Left<*>)
    }

    @Test
    fun `revocation capacity fails closed for nonexistent identifiers`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(maxSessions = 5, maxRevokedSessionIds = 5, clockMillis = now::get)
        repeat(5) { index ->
            storage.invalidate("nonexistent-$index")
        }

        assertFailsWith<SessionCapacityExceededException> { storage.invalidate("nonexistent-over-capacity") }
        assertFailsWith<SessionCapacityExceededException> { storage.write("fresh-session", "token") }
    }

    @Test
    fun `failed commit keeps the token claimed and snapshots redact secrets`() = runBlocking {
        val storage = InMemoryKbffSessionStorage(maxSessionBytes = 8)
        storage.write("session", "secret")
        val snapshot = requireNotNull(storage.readRefreshSnapshot("session"))
        val claim = requireNotNull(storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))

        assertTrue("secret" !in snapshot.toString())
        assertTrue("secret" !in claim.toString())
        assertTrue(claim.claimId !in claim.toString())
        assertFailsWith<IllegalArgumentException> { storage.commitRefresh("session", claim, "oversized") }
        assertEquals(null, storage.readRefreshSnapshot("session"))
        assertEquals(null, storage.claimRefresh("session", snapshot.generation, snapshot.refreshGeneration))
        assertTrue(storage.invalidateRefresh("session", claim))
    }
    @Test
    fun `expired sessions are removed and their capacity can be reused`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            maxSessionBytes = 32,
            idleTimeoutMillis = 10,
            absoluteTimeoutMillis = 100,
            clockMillis = now::get
        )
        storage.write("first", "session-value")
        now.set(1_011)

        assertTrue(storage.readSession("first") is Either.Left<*>)
        storage.write("second", "session-value")
        assertEquals("session-value", storage.read("second"))
    }

    @Test
    fun `absolute timeout is not extended by reads`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            maxSessionBytes = 32,
            idleTimeoutMillis = 100,
            absoluteTimeoutMillis = 20,
            clockMillis = now::get
        )
        storage.write("session", "session-value")
        now.set(1_010)
        assertEquals("session-value", storage.read("session"))
        now.set(1_021)

        assertTrue(storage.readSession("session") is Either.Left<*>)
    }

    @Test
    fun `session count and serialized byte size are bounded`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxSessions = 1,
            maxSessionBytes = 4,
            clockMillis = now::get
        )
        storage.write("first", "1234")

        assertFailsWith<IllegalStateException> { storage.write("second", "1") }
        assertFailsWith<IllegalArgumentException> { storage.write("oversized", "12345") }
    }

    @Test
    fun `invalidated session identifiers cannot be recreated by a delayed write`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("revoked-session", "current-session")
        storage.invalidate("revoked-session")

        assertFailsWith<IllegalStateException> {
            storage.write("revoked-session", "stale-session")
        }
        assertTrue(storage.readSession("revoked-session") is Either.Left<*>)
        storage.write("new-session", "new-session-value")
        assertEquals("new-session-value", storage.read("new-session"))
    }

    @Test
    fun `revoked identifier stays blocked after configured tombstone retention`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxRevokedSessionIds = 1,
            revocationRetentionMillis = 5,
            clockMillis = now::get
        )
        storage.write("revoked-session", "current-session")
        storage.invalidate("revoked-session")
        now.addAndGet(6)

        assertFailsWith<IllegalStateException> {
            storage.write("revoked-session", "delayed-stale-session")
        }
        assertTrue(storage.readSession("revoked-session") is Either.Left<*>)
    }

    @Test
    fun `revocation records expire only after the longer of retention and absolute session lifetime`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxRevokedSessionIds = 1,
            absoluteTimeoutMillis = 10,
            revocationRetentionMillis = 20,
            clockMillis = now::get
        )
        storage.invalidate("revoked-session")
        now.addAndGet(19)

        assertFailsWith<SessionCapacityExceededException> { storage.write("fresh-session", "fresh") }
        now.set(999)
        assertFailsWith<SessionCapacityExceededException> { storage.write("fresh-session", "fresh") }
        now.set(1_020)

        storage.write("fresh-session", "fresh")
        storage.write("revoked-session", "new-session")
        assertEquals("new-session", storage.read("revoked-session"))
    }

    @Test
    fun `revocation retention cannot be shorter than the absolute session lifetime`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxRevokedSessionIds = 1,
            absoluteTimeoutMillis = 10,
            revocationRetentionMillis = 5,
            clockMillis = now::get
        )
        storage.invalidate("revoked-session")
        now.addAndGet(9)

        assertFailsWith<SessionCapacityExceededException> { storage.write("fresh-session", "fresh") }
        now.addAndGet(1)

        storage.write("fresh-session", "fresh")
        assertEquals("fresh", storage.read("fresh-session"))
    }

    @Test
    fun `revocation capacity fails closed instead of evicting old tombstones`() = runBlocking {
        val now = AtomicLong(1_000)
        val storage = InMemoryKbffSessionStorage(
            maxSessions = 3,
            maxRevokedSessionIds = 2,
            revocationRetentionMillis = 300_000,
            clockMillis = now::get
        )
        storage.write("pending-logout", "active")
        repeat(2) { index ->
            val id = "session-$index"
            storage.write(id, "value-$index")
            storage.invalidate(id)
        }

        assertFailsWith<SessionCapacityExceededException> { storage.write("new-session", "session-value") }
        assertFailsWith<SessionCapacityExceededException> { storage.invalidate("pending-logout") }
        assertEquals("active", storage.read("pending-logout"))
        assertFailsWith<IllegalStateException> { storage.write("session-0", "stale") }
    }

    @Test
    fun `consumed transaction can only be read once`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("login-transaction", "transaction-value")

        assertEquals("transaction-value", storage.consume("login-transaction").getOrNull())
        assertTrue(storage.consume("login-transaction") is Either.Left<*>)
    }

    @Test
    fun `small backward NTP clock skew does not invalidate sessions while large skew fails closed`() = runBlocking {
        val now = AtomicLong(100_000L)
        val storage = InMemoryKbffSessionStorage(clockMillis = now::get)
        storage.write("s1", "payload")

        // 50ms backward NTP skew is tolerated
        now.set(99_950L)
        assertEquals("payload", storage.read("s1"))

        val session = KbffSession(sessionId = "s1", createdAt = 100_000L, lastAccessedAt = 100_000L)
        assertTrue(!session.isExpired(nowMillis = 99_950L))

        // Large backward skew (60s) fails closed
        assertTrue(session.isExpired(nowMillis = 40_000L))
        now.set(40_000L)
        assertTrue(storage.readSession("s1") is Either.Left<*>)
    }

    @Test
    fun `refresh snapshot tracks conditionalUpdateRequired and allows idempotent write of committed value while rejecting stale writes`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("s-cond", "initial")
        val initialSnapshot = requireNotNull(storage.readRefreshSnapshot("s-cond"))
        assertEquals(false, initialSnapshot.conditionalUpdateRequired)

        val claim = requireNotNull(storage.claimRefresh("s-cond", initialSnapshot.generation, initialSnapshot.refreshGeneration))
        assertTrue(storage.commitRefresh("s-cond", claim, "rotated"))

        val postRefreshSnapshot = requireNotNull(storage.readRefreshSnapshot("s-cond"))
        assertEquals(true, postRefreshSnapshot.conditionalUpdateRequired)
        assertTrue(storage.updateRefreshSnapshot("s-cond", postRefreshSnapshot.generation, "mutated-after-refresh"))

        // Idempotent write of the already-committed value succeeds cleanly
        storage.write("s-cond", "mutated-after-refresh")
        assertEquals("mutated-after-refresh", storage.read("s-cond"))

        // Stale unversioned write is still rejected
        assertFailsWith<IllegalStateException> {
            storage.write("s-cond", "stale-overwrite")
        }
    }

    @Test
    fun `invalidating session id before initial write records tombstone and rejects subsequent write`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.invalidate("pre-revoked-session-id")

        assertFailsWith<IllegalStateException> {
            storage.write("pre-revoked-session-id", "delayed-initial-write")
        }
        assertTrue(storage.readSession("pre-revoked-session-id") is Either.Left<*>)
    }
}