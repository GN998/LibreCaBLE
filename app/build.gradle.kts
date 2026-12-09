import java.util.Properties
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.gradle.api.tasks.testing.logging.TestLogEvent

plugins {
    id("com.android.application")
}

val localProperties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        load(file.inputStream())
    }
}

// Fall back to default tunnel domain 0 (cable.ua5v.com) when no custom TUNNEL_ID is provided
val rawTunnelId = System.getenv("CUSTOM_TUNNEL_ID")?.takeIf { it.isNotBlank() }
    ?: localProperties.getProperty("TUNNEL_ID")?.takeIf { it.isNotBlank() }
    ?: "0"

val tunnelId = rawTunnelId.toIntOrNull()
    ?: throw GradleException("Build failed: TUNNEL_ID must be a valid integer.")

// Avoid printing raw custom tunnel IDs to public CI build logs
val tunnelMode = if (tunnelId == 0) "default (0)" else "custom"
println("--> [Gradle Build Config] Resolved TUNNEL_ID mode: $tunnelMode")

android {
    namespace = "com.dev.fido.bridge"
    // Compile against API 37 required by OkHttp 5.5.1 AAR metadata while preserving Android 14+ (API 34) runtime floor
    compileSdk = 37

    // Enforce deterministic APK signing certificate so external credential providers
    // can reliably verify the app's SHA-256 fingerprint against their privileged allowlist.
    val keystoreFile = rootProject.file("my-release-key.jks")
    val hasReleaseKeystore = keystoreFile.exists() && keystoreFile.length() > 0L
    val isReleaseSigningRequested = gradle.startParameter.taskNames.any { task ->
        val name = task.substringAfterLast(':')
        name.equals("build", ignoreCase = true) ||
            name.equals("assemble", ignoreCase = true) ||
            name.equals("bundle", ignoreCase = true) ||
            (name.contains("Release", ignoreCase = true) && (
                name.contains("assemble", ignoreCase = true) ||
                    name.contains("bundle", ignoreCase = true) ||
                    name.contains("package", ignoreCase = true) ||
                    name.contains("sign", ignoreCase = true)
                ))
    }

    signingConfigs {
        create("fixedConfig") {
            if (hasReleaseKeystore) {
                storeFile = keystoreFile
                // Prioritize environment variables (CI), fallback to local.properties (local dev)
                storePassword = System.getenv("STORE_PASSWORD") ?: localProperties.getProperty("STORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS") ?: localProperties.getProperty("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD") ?: localProperties.getProperty("KEY_PASSWORD")
            } else if (isReleaseSigningRequested && (System.getenv("CI") == "true" || System.getenv("GITHUB_ACTIONS") == "true")) {
                // Fail fast only on CI release packaging tasks so keyless PR checks and debug builds succeed
                throw GradleException("Build failed: my-release-key.jks is missing in CI environment!")
            }
        }
    }

    defaultConfig {
        applicationId = "com.dev.fido.bridge"
        minSdk = 34
        targetSdk = 37
        versionCode = 23
        versionName = "1.7.3"

        buildConfigField("int", "TUNNEL_ID", "$tunnelId")
    }

    buildTypes {
        release {
            // Bind release signing only when keystore is materialized so keyless R8 and lint checks run cleanly
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("fixedConfig")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        // Keep Java 17 bytecode target; AGP 9+ built-in Kotlin aligns jvmTarget automatically
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        // Disable viewBinding as UI is constructed programmatically, reducing build overhead
        buildConfig = true
    }

    testOptions {
        unitTests {
            // Expose compiled Android resources and framework stubs to JVM Robolectric protocol tests
            isIncludeAndroidResources = true
            isReturnDefaultValues = true
            all { testTask ->
                // Print full assertion diffs and stack traces in CI logs when a JVM regression test fails
                testTask.testLogging {
                    events(TestLogEvent.FAILED)
                    exceptionFormat = TestExceptionFormat.FULL
                    showCauses = true
                    showStackTraces = true
                }
            }
        }
    }
}

dependencies {
    implementation("androidx.core:core:1.19.1")
    implementation("androidx.appcompat:appcompat:1.8.0")

    // Android 14+ CredentialManager (Core API)
    // Omit legacy credentials-play-services-auth dependency to prevent unwanted GMS permissions
    implementation("androidx.credentials:credentials:1.3.0")

    // Coroutines & WebSockets
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    // Use OkHttp 5.x for native RFC 8305 Happy Eyeballs (fastFallback) dual-stack route racing
    // while retaining the eMudhra intermediate CA blocklist on AOSP devices
    implementation("com.squareup.okhttp3:okhttp:5.5.1")

    // Matrix-only QR code generator for CTAP 2.3 client hybrid flow
    implementation("com.google.zxing:core:3.5.4")

    // Host-side JVM regression test dependencies (excluded from debug and release APKs)
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
}