plugins {
    `java-library`
}

val buildWeb by tasks.registering(Exec::class) {
    workingDir = projectDir
    commandLine("npm", "run", "build")
    inputs.dir("src")
    inputs.dir("scripts")
    inputs.file("package.json")
    inputs.file("tsconfig.json")
    outputs.dir(layout.projectDirectory.dir("dist"))
}

tasks.named<ProcessResources>("processResources") {
    dependsOn(buildWeb)
    from(layout.projectDirectory.dir("dist")) {
        into("static")
    }
}

tasks.named<Delete>("clean") {
    delete(layout.projectDirectory.dir("dist"))
}
