package com.knowledgespike.feature.kbff.domain.util

import org.junit.jupiter.api.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class UriUtilsTest {
    @Test
    fun `isTrustedInternalTarget enforces scheme, host, and effective port`() {
        val trusted = listOf("https://api.internal.example/v1")

        assertTrue(UriUtils.isTrustedInternalTarget("https://api.internal.example/v1/items", trusted))
        assertTrue(UriUtils.isTrustedInternalTarget("https://API.INTERNAL.EXAMPLE:443/v1/items?a=1%202", trusted))
        assertFalse(UriUtils.isTrustedInternalTarget("http://api.internal.example/v1/items", trusted))
        assertFalse(UriUtils.isTrustedInternalTarget("https://api.internal.example:8443/v1/items", trusted))
        assertFalse(UriUtils.isTrustedInternalTarget("https://other.internal.example/v1/items", trusted))
        assertFalse(UriUtils.isTrustedInternalTarget("https://user:pass@api.internal.example/v1/items", trusted))
    }

    @Test
    fun `isTrustedInternalTarget handles query parameters and percent-encoded paths without mangling`() {
        val trusted = listOf("http://127.0.0.1:8080/api")

        assertTrue(
            UriUtils.isTrustedInternalTarget(
                "http://127.0.0.1:8080/api/reports/customer%20name/summary%231?filter=a%2Fb&page=2",
                trusted
            )
        )
    }

    @Test
    fun `normalizeReturnUrl rejects embedded double slashes and dot segments while keeping clean relative paths`() {
        kotlin.test.assertEquals(
            "/app/dashboard?tab=1",
            com.knowledgespike.feature.kbff.presentation.route.normalizeReturnUrl("/app/dashboard?tab=1", "/signin-oidc")
        )
        listOf(
            "/.//evil.example.com",
            "/app/../evil",
            "/app/./dashboard",
            "/app//evil"
        ).forEach { unsafePath ->
            kotlin.test.assertEquals(
                "/",
                com.knowledgespike.feature.kbff.presentation.route.normalizeReturnUrl(unsafePath, "/signin-oidc"),
                "Expected fallback '/' for '$unsafePath'"
            )
        }
    }
}
