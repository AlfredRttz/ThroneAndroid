import java.util.Base64

plugins {
    id("com.android.application")
    id("kotlin-android")
}

android {
    namespace = "com.throne.plugin.aether"
    compileSdk = 36
    buildToolsVersion = "35.0.1"

    defaultConfig {
        applicationId = "com.throne.plugin.aether"
        minSdk = 24
        targetSdk = 35
        versionCode = (System.getenv("PLUGIN_VERSION_CODE") ?: "1").toIntOrNull() ?: 1
        versionName = "0.1.0-test"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    val keystoreB64 = System.getenv("SIGNING_KEYSTORE_B64")
    val storePasswordEnv = System.getenv("SIGNING_STORE_PASSWORD")
    val keyAliasEnv = System.getenv("SIGNING_KEY_ALIAS")
    val keyPasswordEnv = System.getenv("SIGNING_KEY_PASSWORD")

    signingConfigs {
        if (!keystoreB64.isNullOrBlank() && !storePasswordEnv.isNullOrBlank() && !keyAliasEnv.isNullOrBlank() && !keyPasswordEnv.isNullOrBlank()) {
            create("release") {
                val ksFile = layout.buildDirectory.file("signing/release.keystore").get().asFile
                ksFile.parentFile.mkdirs()
                ksFile.writeBytes(Base64.getDecoder().decode(keystoreB64))
                storeFile = ksFile
                storePassword = storePasswordEnv
                keyAlias = keyAliasEnv
                keyPassword = keyPasswordEnv
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    packaging {
        jniLibs {
            // Required so libaether.so and libpsiphon-tunnel-core.so are extracted executable in nativeLibraryDir.
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
