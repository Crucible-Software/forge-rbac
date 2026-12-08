plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-library`
}

dependencies {
    compileOnly(libs.bundles.perspectiveGateway)
    compileOnly(libs.jython)
    compileOnly(project(":common"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.assertj)
    testImplementation(libs.bundles.perspectiveGateway)
    testImplementation(libs.jython)
    testImplementation(project(":common"))
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}
