plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.dpibypass"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.example.dpibypass"
        minSdk = 24
        targetSdk = 33
        // В CI номер сборки задаёт GitHub Actions (-PbuildNumber=N): versionCode растёт сам, и приложение понимает, что вышла новая версия.
        val buildNumber = (project.findProperty("buildNumber") as String?)?.toIntOrNull() ?: 0
        versionCode = 100 + buildNumber
        versionName = "1.1.$buildNumber"

        // Публичный репозиторий с готовыми APK, откуда кнопка «Обновить приложение» берёт новую версию.
        buildConfigField("String", "UPDATE_REPO", "\"" + (project.findProperty("updateRepo") as String? ?: "") + "\"")

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    // Постоянный ключ подписи: без него каждая сборка в GitHub Actions подписана новым случайным ключом,
    // и Android не даёт установить новую версию поверх старой. Ключ лежит в репозитории (он не секретный:
    // приложение личное и не публикуется в магазине).
    signingConfigs {
        getByName("debug") {
            storeFile = file("nevzapret-debug.keystore")
            storePassword = "nevzapret"
            keyAlias = "nevzapret"
            keyPassword = "nevzapret"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    // Бинарник tpws лежит в APK под именем libtpws.so и запускается как процесс,
    // поэтому библиотеки нужно распаковывать на диск при установке.
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    // FileProvider: отдаёт скачанный APK системному установщику
    implementation("androidx.core:core:1.12.0")
}
