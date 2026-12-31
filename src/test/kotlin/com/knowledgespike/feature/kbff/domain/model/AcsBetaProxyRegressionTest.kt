package com.knowledgespike.feature.kbff.domain.model

import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class AcsBetaProxyRegressionTest {
    @Test
    fun `production ACS beta configuration rejects Docker HTTP proxy target`() {
        val failure = assertFailsWith<IllegalStateException> {
            betaConfiguration("http://acs-api:5004/api/fieldingrecords").validate()
        }

        assertTrue(failure.message.orEmpty().contains("Proxy endpoint /api/fieldingrecords must use HTTPS"))
    }

    @Test
    fun `production ACS beta configuration accepts its HTTPS proxy target`() {
        betaConfiguration("https://stats-api-beta.knowledgespike.cricket/api/fieldingrecords").validate()
    }

    private fun betaConfiguration(targetUrl: String) = KbffConfiguration().apply {
        oidc {
            authority = "https://ids-beta.knowledgespike.cricket"
            clientId = "acsstats"
            clientSecret = "test-secret"
            redirectUri = "https://stats-beta.knowledgespike.cricket/signin-oidc"
        }
        proxy {
            endpoint("/api/fieldingrecords", targetUrl)
        }
    }
}
