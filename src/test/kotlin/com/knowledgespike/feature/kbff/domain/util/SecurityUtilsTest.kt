package com.knowledgespike.feature.kbff.domain.util

import org.junit.jupiter.api.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecurityUtilsTest {
    @Test
    fun `constantTimeEquals matches equal strings including empty and multi-byte UTF-8`() {
        assertTrue(constantTimeEquals("", ""))
        assertTrue(constantTimeEquals("abc-123", "abc-123"))
        assertTrue(constantTimeEquals("tökén-éàü-🔑", "tökén-éàü-🔑"))
    }

    @Test
    fun `constantTimeEquals rejects unequal, different-length, and null strings`() {
        assertFalse(constantTimeEquals("abc-123", "abc-124"))
        assertFalse(constantTimeEquals("short", "much-longer-token"))
        assertFalse(constantTimeEquals("tökén-é", "tökén-è"))
        assertFalse(constantTimeEquals(null, "token"))
        assertFalse(constantTimeEquals("token", null))
        assertFalse(constantTimeEquals(null, null))
    }
}
