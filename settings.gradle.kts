pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

plugins {
    id("org.zaproxy.common.settings") version "0.5.0"
    id("com.diffplug.spotless") version "6.25.0" apply false
}

rootProject.name = "ptk"

// Test apps and integration tests for the add-on, not released.
include("ptkTest")
