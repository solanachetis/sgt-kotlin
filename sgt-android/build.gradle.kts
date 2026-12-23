plugins {
    id("com.android.library")
    kotlin("android")
    kotlin("plugin.serialization")
    `maven-publish`
}

android {
    namespace = "io.github.solanachetis.sgt.android"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.all {
            it.useJUnitPlatform()
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

val coroutinesVersion = "1.9.0"
val serializationVersion = "1.7.3"
val junitVersion = "5.11.3"

dependencies {
    api(project(":sgt-core"))
    api("com.solanamobile:mobile-wallet-adapter-clientlib-ktx:2.0.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:$coroutinesVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:$serializationVersion")

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:$junitVersion")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:$coroutinesVersion")
    testImplementation("io.ktor:ktor-client-mock:3.0.1")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                artifactId = "sgt-android"
                from(components["release"])
                pom {
                    name.set("sgt-android")
                    description.set("Android Mobile Wallet Adapter (MWA 2.0) and Seed Vault SIWS bridge for sgt-kotlin.")
                }
            }
        }
    }
}
