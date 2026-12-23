package com.knowledgespike.feature.kbff.data.repository

import arrow.core.Either
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class InMemoryKbffSessionStorageTest {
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
    fun `consumed transaction can only be read once`() = runBlocking {
        val storage = InMemoryKbffSessionStorage()
        storage.write("login-transaction", "transaction-value")

        assertEquals("transaction-value", storage.consume("login-transaction").getOrNull())
        assertTrue(storage.consume("login-transaction") is Either.Left<*>)
    }
}