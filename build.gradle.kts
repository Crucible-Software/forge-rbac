import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.modl)
    alias(libs.plugins.kotlin.jvm) apply false
    base
}

allprojects {
    group = "io.forgeui.rbac"
    version = providers.gradleProperty("moduleVersion").getOrElse("0.2.0")
}

subprojects {
    repositories {
        maven("https://nexus.inductiveautomation.com/repository/public/")
        mavenCentral()
    }

    plugins.withId("java") {
        extensions.configure<JavaPluginExtension> {
            sourceCompatibility = JavaVersion.VERSION_17
            targetCompatibility = JavaVersion.VERSION_17
        }
        tasks.withType<JavaCompile>().configureEach {
            options.release.set(17)
        }
    }

    plugins.withId("org.jetbrains.kotlin.jvm") {
        tasks.withType<KotlinCompile>().configureEach {
            compilerOptions {
                jvmTarget.set(JvmTarget.JVM_17)
                apiVersion.set(KotlinVersion.KOTLIN_1_9)
                languageVersion.set(KotlinVersion.KOTLIN_1_9)
            }
        }
    }
}

ignitionModule {
    name.set("Forge RBAC")
    fileName.set("Forge-RBAC-Ignition83-${project.version}.modl")
    id.set("io.forgeui.rbac")
    moduleVersion.set(project.version.toString())
    moduleDescription.set(
        "Open-source tiered RBAC & supervisor escalation module for Ignition 8.3 Perspective: " +
            "pluggable multi-source policy engine (HTTP/MES/File/Native fallback), ISA-95 scope inheritance, " +
            "rbacCan()/rbacReason() expressions, system.forge.rbac.* Jython API, forge.rbac.zone, forge.rbac.gate, " +
            "forge.rbac.escalation-host (Badge + IdP/PIN), and opt-in Tier-2 audit/enforce target-binding overlay."
    )
    requiredIgnitionVersion.set(libs.versions.ignition)
    license.set("license.html")
    freeModule.set(true)

    projectScopes.putAll(
        mapOf(
            ":common" to "GD",
            ":gateway" to "G",
            ":designer" to "D",
            ":web" to "G",
        ),
    )

    moduleDependencySpecs {
        register("com.inductiveautomation.perspective") {
            scope = "GD"
            required = true
        }
    }

    hooks.putAll(
        mapOf(
            "io.forgeui.rbac.gateway.RbacGatewayHook" to "G",
            "io.forgeui.rbac.designer.RbacDesignerHook" to "D",
        ),
    )

    skipModlSigning.set(!providers.gradleProperty("signModule").map { it.toBoolean() }.getOrElse(false))
}
