package com.knowledgespike.feature.kbff.domain.util

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Compares two strings in constant time using UTF-8 bytes to avoid timing side-channels
 * on security-sensitive tokens such as CSRF tokens, login bindings, state, and nonce.
 */
fun constantTimeEquals(expected: String?, actual: String?): Boolean {
    if (expected == null || actual == null) return false
    return MessageDigest.isEqual(
        expected.toByteArray(StandardCharsets.UTF_8),
        actual.toByteArray(StandardCharsets.UTF_8)
    )
}
