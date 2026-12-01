pluginManagement {
    // Flutter Gradle Plugin — required for `flutter build apk` to function.
    includeBuild("D:/flutter/packages/flutter_tools/gradle")

    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

plugins {
    id("dev.flutter.flutter-plugin-loader") version "1.0.0"
    id("com.android.application") version "8.11.1" apply false
    id("org.jetbrains.kotlin.android") version "2.2.20" apply false
    id("org.jetbrains.kotlin.jvm") version "2.2.20" apply false
}

rootProject.name = "secure-chat-android"
include(":app")
include(":journal")
project(":journal").projectDir = file("../../../native/storage/journal")
