plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "dev.offchaincoin.pqdemo"
    compileSdk = 34
    defaultConfig {
        applicationId = "dev.offchaincoin.pqdemo"
        minSdk = 26
        targetSdk = 34
        versionCode = 42
        versionName = "2.27-pq-state-anchor"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        externalNativeBuild {
            cmake {
                cppFlags += "-std=c++17"
                arguments += "-DANDROID_STL=c++_static"
            }
        }
    }
    externalNativeBuild {
        cmake {
            path = file("../../android/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    signingConfigs {
        create("release") {
            val ks = System.getenv("OCPQ_RELEASE_KEYSTORE")
            if (ks != null) {
                storeFile = file(ks)
                storePassword = System.getenv("OCPQ_RELEASE_PASSWORD")
                keyAlias = "offchaincoin-release"
                keyPassword = System.getenv("OCPQ_RELEASE_PASSWORD")
            }
        }
        getByName("debug") {
            val ks = System.getenv("OCPQ_DEBUG_KEYSTORE")
            if (ks != null) {
                storeFile = file(ks)
                storePassword = System.getenv("OCPQ_DEBUG_PASSWORD")
                keyAlias = "androiddebugkey"
                keyPassword = System.getenv("OCPQ_DEBUG_PASSWORD")
            }
        }
    }
    buildTypes {
        debug { signingConfig = signingConfigs.getByName("debug") }
        release { isMinifyEnabled = false; signingConfig = signingConfigs.getByName("release") }
    }
    buildFeatures { buildConfig = true }
    lint { checkReleaseBuilds = false } // offline toolchain: no lint-gradle cache
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    packaging { jniLibs { useLegacyPackaging = false } }
}
dependencies { implementation("com.google.zxing:core:3.5.3") }
