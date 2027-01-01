plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.maven.publish)
}

description = "Ktor server authentication provider for Cloudflare Access JWTs, built on cf-access-jvm. " +
    "Not affiliated with Cloudflare."

dependencies {
    api(project(":cf-access-jvm"))
    api(libs.ktor.server.auth)

    testImplementation(libs.ktor.server.test.host)
    testImplementation(platform(libs.junit5.bom))
    testImplementation(libs.junit5.jupiter)
    testRuntimeOnly(libs.junit5.launcher)
}
