import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    `java-library`
    id("org.zaproxy.add-on")
    id("com.diffplug.spotless")
    id("org.zaproxy.common")
}

repositories {
    mavenCentral()
}

version = "0.0.1"
description = "Test apps and integration tests for the OWASP PTK add-on."

zapAddOn {
    addOnId.set("ptkTest")
    addOnName.set("OWASP PTK Test Add-on")
    zapVersion.set("2.17.0")
    addOnStatus.set(AddOnStatus.ALPHA)

    manifest {
        author.set("ZAP Dev Team")

        dependencies {
            addOns {
                register("dev") {
                    version.set(">=0.11.0")
                }
                register("ptk") {
                    version.set(">=0.12.0")
                }
            }
        }
    }
}

val zapAddOn by configurations.creating

configurations {
    "compileOnly" {
        extendsFrom(zapAddOn)
    }

    "testImplementation" {
        extendsFrom(zapAddOn)
    }
}

dependencies {
    zapAddOn("org.zaproxy.addon:dev:0.11.0")
    // Only to compile against the dev add-on, its test pages are network message handlers. The
    // latest version on Maven Central, at runtime the installed version is used.
    zapAddOn("org.zaproxy.addon:network:0.25.0")

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.mockito:mockito-core:5.25.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    val javaVersion = JavaVersion.VERSION_17
    sourceCompatibility = javaVersion
    targetCompatibility = javaVersion
}

tasks.named<Test>("test") {
    useJUnitPlatform()
}
