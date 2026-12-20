plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.oauthlab.demo"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.oauthlab.demo"
        minSdk = 28 // passkeys through Credential Manager need Android 9+
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    signingConfigs {
        // A debug key committed to the repo, so every machine builds an app with the
        // same signing certificate. The AS lists that certificate's SHA-256 in
        // /.well-known/assetlinks.json, which is what lets this app use the AS's
        // passkeys (lesson 10). Lab only: anyone can sign an app with this key.
        // A real app lists only its release key, which never leaves the company.
        getByName("debug") {
            storeFile = file("debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        debug { signingConfig = signingConfigs.getByName("debug") }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.09.03"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    // Custom Tabs: the browser login (PKCE and DPoP tabs)
    implementation("androidx.browser:browser:1.8.0")
    // Credential Manager: passkeys (Passkey tab)
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.3.0")
}
