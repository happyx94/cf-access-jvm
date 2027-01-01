import com.vanniktech.maven.publish.MavenPublishBaseExtension
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension

plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.maven.publish) apply false
    alias(libs.plugins.bcv)
}

val libVersion = providers.gradleProperty("VERSION_NAME").getOrElse("0.1.0-SNAPSHOT")

subprojects {
    group = "io.github.happyx94"
    version = libVersion

    plugins.withId("org.jetbrains.kotlin.jvm") {
        extensions.configure<KotlinJvmProjectExtension> {
            explicitApi()
            jvmToolchain(17)
            compilerOptions {
                // Unique META-INF/*.kotlin_module name per artifact.
                moduleName.set(project.name)
                jvmTarget.set(JvmTarget.JVM_17)
                freeCompilerArgs.addAll("-Xjdk-release=17", "-Xsuppress-version-warnings")
            }
        }
        extensions.configure<JavaPluginExtension> {
            sourceCompatibility = JavaVersion.VERSION_17
            targetCompatibility = JavaVersion.VERSION_17
        }
        tasks.withType<Test>().configureEach {
            useJUnitPlatform()
            testLogging {
                events("passed", "skipped", "failed")
                exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            }
        }
    }

    plugins.withId("com.vanniktech.maven.publish") {
        extensions.configure<MavenPublishBaseExtension> {
            publishToMavenCentral()
            if (providers.gradleProperty("signingInMemoryKey").isPresent) {
                signAllPublications()
            }
            coordinates("io.github.happyx94", project.name, libVersion)
            pom {
                name.set(project.name)
                description.set(provider { project.description })
                url.set("https://github.com/happyx94/cf-access-jvm")
                inceptionYear.set("2027")
                licenses {
                    license {
                        name.set("The Apache Software License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
                developers {
                    developer {
                        id.set("happyx94")
                        name.set("Lu Labs (happyx94)")
                        url.set("https://github.com/happyx94")
                    }
                }
                organization {
                    name.set("Lu Labs")
                    url.set("https://github.com/happyx94")
                }
                scm {
                    url.set("https://github.com/happyx94/cf-access-jvm")
                    connection.set("scm:git:git://github.com/happyx94/cf-access-jvm.git")
                    developerConnection.set("scm:git:ssh://git@github.com/happyx94/cf-access-jvm.git")
                }
                issueManagement {
                    system.set("GitHub")
                    url.set("https://github.com/happyx94/cf-access-jvm/issues")
                }
            }
        }
    }
}
