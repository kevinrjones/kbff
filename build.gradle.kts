import com.github.benmanes.gradle.versions.updates.DependencyUpdatesTask
import org.gradle.kotlin.dsl.invoke

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.gitVersion)
    alias(libs.plugins.versionUpdate)
    alias(libs.plugins.catalogUpdate)
    java
    alias(libs.plugins.vanniktech.maven.publish)
}

val gitVersion: groovy.lang.Closure<String> by extra

fun getAppVersion(): String {
    val rawVersion = providers.gradleProperty("appVersion").orNull
        ?: providers.environmentVariable("ACS_API_APP_VERSION").orNull
        ?: try {
            gitVersion().replace(".dirty", "")
        } catch (_: Exception) {
            "0.0.0-dev"
        }

    return rawVersion.removePrefix("v")
}

group = "com.knowledgespike"
version = getAppVersion()

repositories {
    mavenCentral()
}

dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    implementation(platform(libs.netty.bom))
    implementation(platform(libs.ktor.bom))

    implementation(libs.arrow.core)
    implementation(libs.arrow.functions)

    implementation(libs.ktor.server.core)
    implementation(libs.ktor.server.auth)
    implementation(libs.ktor.server.sessions)
    implementation(libs.ktor.server.hsts)
    implementation(libs.ktor.server.content.negotiation)
    implementation(libs.ktor.client.core)
    implementation(libs.ktor.client.content.negotiation)
    implementation(libs.ktor.serialization.kotlinx.json)
    implementation(libs.nimbus.jose.jwt)
    implementation(libs.nimbus.oauth2.oidc.sdk)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.ktor.server.netty)
    testImplementation(libs.logback)
    testImplementation(libs.koin.ktor)
    testImplementation(libs.ktor.server.test.host)
    testImplementation(libs.ktor.client.cio)
    testImplementation(libs.ktor.client.mock)
    testImplementation(libs.kotlin.test)
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.mockk)
    testImplementation(libs.strikt.core)
    testRuntimeOnly(libs.junit.jupiter.engine)

    constraints {
        testImplementation(libs.objenesis) {
            because("Fix CVE-2026-116486 in transitive dependency of io.mockk:mockk")
        }
    }
}

tasks.test {
    useJUnitPlatform()
}

tasks.register("publishLocal") {
    group = "publishing"
    description = "Publishes all Maven publications to the local Maven repository."
    dependsOn("publishToMavenLocal")
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        freeCompilerArgs.add("-Xcontext-parameters")
    }
}

val hasSigningCredentials =
    providers.gradleProperty("signingInMemoryKey").map { it.isNotBlank() }.getOrElse(false) &&
        providers.gradleProperty("signingInMemoryKeyPassword").map { it.isNotBlank() }.getOrElse(false)

gradle.taskGraph.whenReady {
    val nonLocalPublishTasks = allTasks.filter { task ->
        val lower = task.name.lowercase()
        lower.startsWith("publish") &&
            !lower.contains("mavenlocal") &&
            task.name != "publishLocal"
    }
    if (nonLocalPublishTasks.isNotEmpty() && !hasSigningCredentials) {
        throw GradleException(
            "Non-local publication requires non-blank 'signingInMemoryKey' and 'signingInMemoryKeyPassword' Gradle properties."
        )
    }
}

mavenPublishing {
    publishToMavenCentral()
//    publishToMavenCentral(automaticRelease = true)
    if (hasSigningCredentials) {
        signAllPublications()
    }

    pom {
        name.set("KBFF")
        description.set("Ktor Backend-for-Frontend Library")
        url.set("https://github.com/kevinrjones/kbff")
        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("kevinrjones")
                name.set("Kevin Jones")
                email.set("kevin@knowledgespike.com")
            }
        }
        scm {
            connection.set("scm:git:git://github.com/kevinrjones/kbff.git")
            developerConnection.set("scm:git:ssh://github.com/kevinrjones/kbff.git")
            url.set("https://github.com/kevinrjones/kbff")
        }
    }
}

fun isNonStable(version: String): Boolean {
    val stableKeyword = listOf("RELEASE", "FINAL", "GA").any { version.uppercase().contains(it) }
    val regex = "^[0-9,.v-]+(-r)?$".toRegex()
    val isStable = stableKeyword || regex.matches(version)
    return isStable.not()
}

tasks.withType<DependencyUpdatesTask> {
    rejectVersionIf {
        isNonStable(candidate.version)
    }
}