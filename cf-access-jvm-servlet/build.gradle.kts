import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.maven.publish)
}

description = "Jakarta Servlet filter for Cloudflare Access JWTs, built on cf-access-jvm. Not affiliated with Cloudflare."

kotlin {
    coreLibrariesVersion = "2.1.21"
    compilerOptions {
        apiVersion.set(KotlinVersion.KOTLIN_2_1)
        languageVersion.set(KotlinVersion.KOTLIN_2_1)
    }
}

dependencies {
    api(project(":cf-access-jvm"))
    compileOnly(libs.servlet.api)

    testImplementation(libs.servlet.api)
    testImplementation(platform(libs.junit5.bom))
    testImplementation(libs.junit5.jupiter)
    testRuntimeOnly(libs.junit5.launcher)
}
