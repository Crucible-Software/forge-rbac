pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        maven("https://nexus.inductiveautomation.com/repository/public/")
    }
}

rootProject.name = "forge-rbac"

include(":common", ":gateway", ":designer", ":web")
