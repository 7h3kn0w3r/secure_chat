allprojects {
    repositories {
        google()
        mavenCentral()
    }
}

// Redirect root & :app build outputs to apps/mobile/build/ so `flutter build apk`
// finds build/app/outputs/flutter-apk/app-release.apk natively.
val newBuildDir: Directory = rootProject.layout.buildDirectory.dir("../../build").get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    if (project.name == "app") {
        val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
        project.layout.buildDirectory.value(newSubprojectBuildDir)
    }
}
