package com.knowledgespike.feature.kbff.domain.model

import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith

class KbffConfigurationSecurityTest {
    @Test
    fun `production rejects insecure oidc endpoints`() {
        val configuration = KbffConfiguration().apply {
            oidc {
                authority = "http://identity.example.com"
                redirectUri = "http://app.example.com/signin-oidc"
                postLogoutRedirectUri = "https://app.example.com/logout-callback"
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `production rejects insecure provider endpoint origins`() {
        val configuration = KbffConfiguration().apply {
            oidc {
                authority = "https://identity.example.com"
                allowedEndpointOrigins = listOf("http://keys.example.com")
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `production rejects insecure proxy targets`() {
        val configuration = KbffConfiguration().apply {
            proxy {
                endpoint("/api", "http://api.example.com")
            }
        }

        assertFailsWith<IllegalStateException> { configuration.validate() }
    }

    @Test
    fun `nonproduction allows explicit loopback http endpoints`() {
        val configuration = KbffConfiguration().apply {
            environment(isProduction = false)
            oidc {
                authority = "https://identity.example.com"
                allowedEndpointOrigins = listOf("http://127.0.0.1:8081")
            }
            proxy {
                endpoint("/api", "http://127.0.0.1:8082/api")
            }
        }

        configuration.validate()
    }
}