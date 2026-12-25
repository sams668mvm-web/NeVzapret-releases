package com.example.dpibypass

import android.app.ActivityManager
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import hev.htproxy.TProxyService
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Диагностический отчёт: показывается на экране «Диагностика» и сохраняется в TXT.
 * В отчёт не попадают пароли, ключи и содержимое трафика: только параметры устройства, сети и результаты проверок.
 */
object Report {

    fun build(ctx: Context): String {
        val sb = StringBuilder()
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.ROOT).format(Date())
        val hms = SimpleDateFormat("HH:mm:ss", Locale.ROOT)

        sb.append("NeVZapret: диагностический отчёт\n")
        sb.append("Время диагностики: ").append(now).append('\n')
        sb.append("Статус: ").append(Status.state.title)
        if (Status.detail.isNotEmpty()) sb.append(" (").append(Status.detail.lines().first().take(80)).append(')')
        sb.append("\n\n")

        // ---- устройство ----
        sb.append("== Устройство ==\n")
        sb.append("Производитель: ").append(Build.MANUFACTURER).append('\n')
        sb.append("Модель: ").append(Build.MODEL).append(" (").append(Build.DEVICE).append(")\n")
        sb.append("Android: ").append(Build.VERSION.RELEASE).append(", API ").append(Build.VERSION.SDK_INT).append('\n')
        sb.append("Архитектура CPU: ").append(Build.SUPPORTED_ABIS.joinToString()).append('\n')
        sb.append("Приложение: ").append(appVersion(ctx)).append('\n')
        try {
            val pm = ctx.packageManager
            val tv = pm.hasSystemFeature("android.software.leanback") || pm.hasSystemFeature("android.hardware.type.television")
            sb.append("Android TV / Google TV: ").append(if (tv) "да" else "нет").append('\n')
            val mi = ActivityManager.MemoryInfo()
            (ctx.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).getMemoryInfo(mi)
            sb.append("Память: всего ").append(mi.totalMem / 1048576).append(" МБ, свободно ").append(mi.availMem / 1048576).append(" МБ\n")
        } catch (e: Exception) {
            sb.append("Память: не удалось определить\n")
        }
        sb.append("Нативные библиотеки: ").append(natives(ctx)).append('\n')
        versions(ctx)?.let { sb.append("Версии компонентов:\n").append(it.trim().prependIndent("  ")).append('\n') }
        sb.append('\n')

        // ---- сеть ----
        sb.append("== Сеть ==\n")
        try {
            val s = Net.snapshot(ctx)
            if (s == null) {
                sb.append("Подключение: не определено\n")
            } else {
                sb.append("Подключение: ").append(s.transport).append(if (s.validated) ", выход в интернет подтверждён" else ", выход в интернет не подтверждён").append('\n')
                sb.append("IPv6: ").append(if (s.v6Global && s.v6Route) "есть" else if (s.v6Global) "адрес есть, маршрута нет" else "нет").append('\n')
                sb.append("DNS-серверы сети: ").append(s.dnsServers.joinToString().ifEmpty { "нет данных" }).append('\n')
                sb.append("Частный DNS: ").append(s.privateDns).append('\n')
                sb.append("MTU сети: ").append(if (s.mtu > 0) s.mtu.toString() else "нет данных").append('\n')
            }
        } catch (e: Exception) {
            sb.append("Подключение: ошибка чтения (").append(e.javaClass.simpleName).append(")\n")
        }
        if (Status.ipMode.isNotEmpty()) sb.append("Режим сети: ").append(Status.ipMode).append('\n')
        if (Status.mtuInfo.isNotEmpty()) sb.append("MTU туннеля: ").append(Status.mtuInfo).append('\n')
        if (Status.dnsInfo.isNotEmpty()) sb.append(Status.dnsInfo.prependIndent("  ")).append('\n')
        if (Status.tunInfo.isNotEmpty()) sb.append("DNS через туннель: ").append(Status.tunInfo).append('\n')
        sb.append('\n')

        sb.append("== Тип блокировки без обхода ==\n")
        sb.append(if (Status.blockInfo.isEmpty()) "Проверка ещё не выполнялась\n" else Status.blockInfo + "\n")
        sb.append('\n')

        // ---- компоненты ----
        sb.append("== Компоненты ==\n")
        for (n in Status.COMP_NAMES) {
            val c = Status.components[n]
            val mark = when (c?.ok) {
                true -> "[OK]  "
                false -> "[СБОЙ]"
                null -> "[ -- ]"
            }
            sb.append(mark).append(' ').append(n)
            if (c != null && c.note.isNotEmpty()) sb.append(": ").append(c.note)
            sb.append('\n')
        }
        sb.append('\n')

        // ---- проверка ресурсов ----
        sb.append("== Проверка ресурсов (TCP/HTTPS через обход) ==\n")
        val checks = Status.checks
        if (checks.isEmpty()) {
            sb.append("Проверок ещё не было\n")
        } else {
            for (r in checks) {
                sb.append(if (r.ok) "[OK]  " else "[СБОЙ]").append(' ').append(r.name)
                    .append(": ").append(r.note).append(" (").append(r.ms).append(" мс)")
                if (!r.required) sb.append(" [справочно]")
                sb.append('\n')
            }
            sb.append("Проверено в ").append(hms.format(Date(Status.checksAt))).append('\n')
        }
        if (Status.quicInfo.isNotEmpty()) sb.append("UDP/QUIC: ").append(Status.quicInfo).append('\n')
        if (Status.udpInfo.isNotEmpty()) sb.append("UDP через фасад: ").append(Status.udpInfo).append('\n')
        if (Status.manualChecks.isNotEmpty()) sb.append("\nПроверка по запросу:\n").append(Status.manualChecks.prependIndent("  ")).append('\n')
        sb.append('\n')

        // ---- стратегия ----
        sb.append("== Стратегия ==\n")
        val active = Status.strategies.lastOrNull { it.ok }
        if (Status.strategyId.isNotEmpty() && active != null) {
            sb.append("Используется: ").append(Status.strategyId).append("  ")
                .append(if (active.args.isEmpty()) "без обхода" else active.args.joinToString(" ")).append('\n')
        } else {
            sb.append("Рабочая стратегия не выбрана\n")
        }
        sb.append("Журнал подбора (идентификатор, результат, время, параметры, причина отказа):\n")
        if (Status.strategies.isEmpty()) sb.append("  записей нет\n")
        for (r in Status.strategies) {
            sb.append("  ").append(r.id).append(if (r.ok) " [OK]   " else " [отказ] ")
                .append(String.format(Locale.ROOT, "%.1f с", r.ms / 1000.0)).append("  ")
                .append(if (r.args.isEmpty()) "без обхода" else r.args.joinToString(" "))
            if (r.reason.isNotEmpty()) sb.append("  : ").append(r.reason)
            sb.append('\n')
        }
        sb.append('\n')

        // ---- ошибки ----
        sb.append("== Ошибки и восстановление ==\n")
        sb.append("Последняя ошибка: ").append(Status.lastError.ifEmpty { "нет" }).append('\n')
        sb.append("Последнее восстановление: ").append(Status.lastRecovery.ifEmpty { "не было" }).append('\n')
        sb.append("Перезапусков за последние 10 минут: ").append(Status.recoveries).append('\n')
        if (Status.hint.isNotEmpty()) sb.append("Подсказка: ").append(Status.hint).append('\n')
        Status.crash?.let { sb.append("Прошлый сбой приложения:\n").append(it.prependIndent("  ")).append('\n') }
        sb.append('\n')

        sb.append("== Журнал событий ==\n")
        val ev = Status.events()
        if (ev.isEmpty()) sb.append("  пусто\n")
        for (e in ev) sb.append("  ").append(e).append('\n')
        sb.append("\nОтчёт не содержит паролей, ключей и содержимого трафика.\n")
        return sb.toString()
    }

    private fun appVersion(ctx: Context): String = try {
        val pi = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        pi.versionName + " (код " + versionCode(pi) + ")"
    } catch (e: PackageManager.NameNotFoundException) {
        "неизвестна"
    }

    @Suppress("DEPRECATION")
    private fun versionCode(pi: android.content.pm.PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else pi.versionCode.toLong()

    /** Какие нативные библиотеки есть в приложении и загружается ли hev на этом устройстве. */
    private fun natives(ctx: Context): String {
        val dir = File(ctx.applicationInfo.nativeLibraryDir)
        val libs = dir.listFiles()?.filter { it.name.endsWith(".so") }?.joinToString { it.name } ?: "нет"
        val hev = try {
            TProxyService.TProxyIsRunning()
            "hev загружена"
        } catch (e: Throwable) {
            "hev НЕ загружена (${e.javaClass.simpleName})"
        }
        return "$libs; $hev"
    }

    private fun versions(ctx: Context): String? = try {
        ctx.assets.open("native-versions.txt").bufferedReader().use { it.readText() }
    } catch (e: Exception) {
        null
    }

    /**
     * Сохраняет отчёт в TXT. Порядок: «Загрузки/NeVZapret» (Android 10+ без разрешений),
     * общая папка Download (старые версии), затем папка приложения. Возвращает понятное описание места.
     */
    fun save(ctx: Context, text: String): String {
        val name = "NeVZapret_report_" + SimpleDateFormat("yyyyMMdd_HHmmss", Locale.ROOT).format(Date()) + ".txt"
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                val v = ContentValues().apply {
                    put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                    put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
                    put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/NeVZapret")
                }
                val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v)
                if (uri != null) {
                    ctx.contentResolver.openOutputStream(uri)?.use { it.write(text.toByteArray()) }
                    return "Загрузки/NeVZapret/$name"
                }
            } catch (e: Exception) {
                Status.event("сохранение в Загрузки не удалось: ${e.javaClass.simpleName}")
            }
        } else {
            try {
                val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "NeVZapret")
                if (dir.isDirectory || dir.mkdirs()) {
                    val f = File(dir, name)
                    f.writeText(text)
                    return "Download/NeVZapret/$name"
                }
            } catch (e: Exception) {
                Status.event("сохранение в Download не удалось: ${e.javaClass.simpleName}")
            }
        }
        val dir = ctx.getExternalFilesDir("reports") ?: File(ctx.filesDir, "reports")
        dir.mkdirs()
        val f = File(dir, name)
        f.writeText(text)
        return f.absolutePath
    }
}
