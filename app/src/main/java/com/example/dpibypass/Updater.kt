package com.example.dpibypass

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Обновление приложения «по кнопке». Новая версия берётся из последнего релиза публичного репозитория
 * BuildConfig.UPDATE_REPO (его заполняет GitHub Actions). В описании релиза есть строка «versionCode=N»,
 * к релизу приложен файл NeVZapret.apk.
 * Приложение исключено из VPN-туннеля, поэтому обновление идёт напрямую, обход для него не нужен.
 */
object Updater {
    class Release(val code: Int, val name: String, val url: String, val size: Long)

    sealed class Check {
        class Newer(val r: Release) : Check()
        class UpToDate(val current: Int) : Check()
        class Failed(val msg: String) : Check()
    }

    fun currentCode(ctx: Context): Int = try {
        val p = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        if (Build.VERSION.SDK_INT >= 28) p.longVersionCode.toInt() else @Suppress("DEPRECATION") p.versionCode
    } catch (e: Exception) {
        0
    }

    private fun open(url: String): HttpURLConnection {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15000
        c.readTimeout = 20000
        c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", "NeVZapret-updater")
        c.setRequestProperty("Accept", "application/vnd.github+json")
        return c
    }

    fun check(ctx: Context): Check {
        val repo = BuildConfig.UPDATE_REPO
        if (repo.isEmpty()) return Check.Failed("Обновление не настроено: эта сборка сделана без адреса репозитория обновлений")
        return try {
            val c = open("https://api.github.com/repos/$repo/releases/latest")
            when (val code = c.responseCode) {
                200 -> {
                    val j = JSONObject(c.inputStream.bufferedReader().use { it.readText() })
                    val body = j.optString("body")
                    val newCode = Regex("versionCode=(\\d+)").find(body)?.groupValues?.get(1)?.toIntOrNull()
                        ?: return Check.Failed("В релизе нет номера версии")
                    val assets = j.optJSONArray("assets")
                    var url = ""
                    var size = 0L
                    if (assets != null) {
                        for (i in 0 until assets.length()) {
                            val a = assets.getJSONObject(i)
                            if (a.optString("name").endsWith(".apk")) {
                                url = a.optString("browser_download_url")
                                size = a.optLong("size")
                                break
                            }
                        }
                    }
                    if (url.isEmpty()) return Check.Failed("В релизе нет APK-файла")
                    val cur = currentCode(ctx)
                    if (newCode > cur) Check.Newer(Release(newCode, j.optString("name", "$newCode"), url, size))
                    else Check.UpToDate(cur)
                }
                404 -> Check.Failed("Релизов пока нет (репозиторий $repo пуст или не публичный)")
                403, 429 -> Check.Failed("GitHub временно ограничил запросы, повторите позже")
                else -> Check.Failed("GitHub ответил кодом $code")
            }
        } catch (e: Exception) {
            Check.Failed("Нет связи с GitHub: ${e.javaClass.simpleName}")
        }
    }

    /** Скачивает APK в кэш приложения. onProgress получает проценты (или -1, если размер неизвестен). */
    fun download(ctx: Context, r: Release, onProgress: (Int) -> Unit): File {
        val dir = File(ctx.cacheDir, "updates").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val out = File(dir, "NeVZapret.apk")
        val c = open(r.url)
        c.setRequestProperty("Accept", "application/octet-stream")
        c.readTimeout = 30000
        if (c.responseCode != 200) throw java.io.IOException("сервер ответил кодом ${c.responseCode}")
        val total = if (c.contentLengthLong > 0) c.contentLengthLong else r.size
        var done = 0L
        var lastPct = -2
        c.inputStream.use { inp ->
            out.outputStream().use { o ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = inp.read(buf)
                    if (n < 0) break
                    o.write(buf, 0, n)
                    done += n
                    val pct = if (total > 0) (done * 100 / total).toInt() else -1
                    if (pct != lastPct) {
                        lastPct = pct
                        onProgress(pct)
                    }
                }
            }
        }
        if (total > 0 && done != total) {
            out.delete()
            throw java.io.IOException("файл скачан не полностью")
        }
        return out
    }

    /** Открывает системный установщик. Возвращает текст ошибки или null, если установщик открыт. */
    fun install(ctx: Context, apk: File): String? {
        if (Build.VERSION.SDK_INT >= 26 && !ctx.packageManager.canRequestPackageInstalls()) {
            return try {
                ctx.startActivity(
                    Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
                "Разрешите приложению установку из неизвестных источников, затем нажмите «Обновить приложение» ещё раз"
            } catch (e: ActivityNotFoundException) {
                "На этом устройстве нет экрана разрешения установки: включите установку из неизвестных источников в настройках ТВ"
            }
        }
        return try {
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.updates", apk)
            ctx.startActivity(
                Intent(Intent.ACTION_VIEW)
                    .setDataAndType(uri, "application/vnd.android.package-archive")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            null
        } catch (e: ActivityNotFoundException) {
            "В этой прошивке нет системного установщика приложений"
        } catch (e: Exception) {
            "Не удалось открыть установщик: ${e.javaClass.simpleName}"
        }
    }
}
