package com.knowledgespike.feature.kbff.domain.model

import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class BuildSecurityPolicyTest {
    @Test
    fun `ktor modules use the version catalog bom`() {
        val catalog = Files.readString(Path.of("gradle/libs.versions.toml"))
        val build = Files.readString(Path.of("build.gradle.kts"))
        assertTrue(catalog.contains("ktor-bom = { module = \"io.ktor:ktor-bom\", version.ref = \"ktor\" }"))
        assertTrue(build.contains("implementation(platform(libs.ktor.bom))"))
    }
    @Test
    fun `workflow actions are pinned and write permissions are release-only`() {
        val workflow = Files.readString(Path.of(".github/workflows/build.yml"))

        assertTrue(Regex("(?m)^\\s*- uses: [^\\s]+@[a-f0-9]{40}").containsMatchIn(workflow))
        assertFalse(Regex("(?m)^\\s*- uses: [^\\s]+@v[0-9]+").containsMatchIn(workflow))
        assertTrue(workflow.contains("contents: read"))
        assertTrue(workflow.contains("contents: write"))
        assertFalse(workflow.contains("packages: write"))
        assertTrue(workflow.contains("release:\n    if: startsWith(github.ref, 'refs/tags/v')"))
    }

    @Test
    fun `dependabot and dependency submission workflow follow security policy`() {
        val dependabot = Files.readString(Path.of(".github/dependabot.yml"))
        assertTrue(dependabot.contains("package-ecosystem: \"gradle\""))
        assertTrue(dependabot.contains("package-ecosystem: \"github-actions\""))

        val dependencySubmission = Files.readString(Path.of(".github/workflows/dependency-submission.yml"))
        val usesMatches = Regex("(?m)^\\s*(?:-\\s*)?uses:\\s*([^\\s]+)")
            .findAll(dependencySubmission)
            .map { it.groupValues[1] }
            .toList()

        assertTrue(usesMatches.isNotEmpty())
        assertTrue(usesMatches.all { Regex("^[^@]+@[a-f0-9]{40}$").matches(it) })
        assertFalse(dependencySubmission.contains("pull_request:"))
    }

    @Test
    fun `wrapper distribution checksum matches the pinned Gradle release`() {
        val wrapper = Files.readString(Path.of("gradle/wrapper/gradle-wrapper.properties"))
        val checksum = Regex("(?m)^distributionSha256Sum=([a-f0-9]{64})$")
            .find(wrapper)
            ?.groupValues
            ?.getOrNull(1)

        assertEquals("9.9.4", Regex("gradle-([0-9.]+)-bin\\.zip").find(wrapper)?.groupValues?.get(1))
        assertNotNull(checksum)
        assertEquals("b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b", checksum)
    }

    @Test
    fun `published library runtime dependencies exclude netty, logback, and koin`() {
        val build = Files.readString(Path.of("build.gradle.kts"))
        assertFalse(build.contains("implementation(libs.ktor.server.netty)"))
        assertFalse(build.contains("implementation(libs.logback)"))
        assertFalse(build.contains("implementation(libs.koin.ktor)"))
    }

    @Test
    fun `version catalog libraries use version ref gitignore excludes secrets and non-local publishing requires signing`() {
        val catalogLines = Files.readAllLines(Path.of("gradle/libs.versions.toml"))
        var inLibraries = false
        val libraryEntries = mutableListOf<String>()
        for (rawLine in catalogLines) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            if (line.startsWith("[")) {
                inLibraries = line == "[libraries]"
                continue
            }
            if (inLibraries) libraryEntries += line
        }
        assertTrue(libraryEntries.isNotEmpty())
        libraryEntries.forEach { entry ->
            assertTrue(entry.contains("version.ref ="), "Library entry must use version.ref: $entry")
        }

        val gitignore = Files.readString(Path.of(".gitignore"))
        listOf(".DS_Store", "*.pem", "*.key", "*.p12", "*.jks", "*.keystore", "!src/test/resources/security/kbff-test-keystore.p12")
            .forEach { pattern ->
                assertTrue(gitignore.contains(pattern), "Expected .gitignore to contain '$pattern'")
            }

        val build = Files.readString(Path.of("build.gradle.kts"))
        assertTrue(build.contains("Non-local publication requires non-blank 'signingInMemoryKey' and 'signingInMemoryKeyPassword'"))
    }
}