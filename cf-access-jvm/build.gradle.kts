import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.maven.publish)
}

description = "Verify Cloudflare Access JWTs (Cf-Access-Jwt-Assertion) on the JVM: JWKS cache with key rotation, " +
    "RS256 signature, aud, iss and expiry checks. Not affiliated with Cloudflare."

kotlin {
    // Keep the kotlin-stdlib floor low for apps that pin an older Kotlin.
    coreLibrariesVersion = "2.1.21"
    compilerOptions {
        apiVersion.set(KotlinVersion.KOTLIN_2_1)
        languageVersion.set(KotlinVersion.KOTLIN_2_1)
    }
}

dependencies {
    api(libs.nimbus.jose.jwt)

    testImplementation(platform(libs.junit5.bom))
    testImplementation(libs.junit5.jupiter)
    testRuntimeOnly(libs.junit5.launcher)
}
