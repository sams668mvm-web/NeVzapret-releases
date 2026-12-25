package com.example.dpibypass

import android.content.Context
import android.util.Log
import java.io.File

/** Статусы приложения (раздел 12 ТЗ): title показывается пользователю. */
enum class State(val title: String) {
    OFF("Ожидание"),
    STARTING("Запуск"),
    NETCHECK("Проверка сети"),
    SEARCHING("Подбор стратегии"),
    TUNNEL("Запуск туннеля"),
    YTCHECK("Проверка YouTube"),
    ON("Работает"),
    RECOVERING("Восстановление"),
    STOPPING("Остановка"),
    ERROR("Ошибка")
}

/** Результат проверки одного ресурса. required = false означает «только для информации». */
data class CheckResult(val name: String, val required: Boolean, val ok: Boolean, val note: String, val ms: Long)

/** Запись журнала подбора: идентификатор, параметры, результат, время и причина отказа. */
data class StrategyResult(
    val id: String,
    val args: List<String>,
    val ok: Boolean,
    val ms: Long,
    val reason: String
)

/** Состояние одного компонента: ok = null означает «ещё не проверялся». */
data class Comp(val ok: Boolean?, val note: String)

/** Общее состояние сервиса для экрана. Сервис и экран живут в одном процессе. */
object Status {
    /** Компоненты в порядке показа на экране. */
    val COMP_NAMES = listOf("VPN Service", "TUN", "HEV Tunnel", "SOCKS5", "tpws", "DNS")

    @Volatile
    var state: State = State.OFF
        private set

    @Volatile
    var detail: String = ""
        private set

    @Volatile
    var listener: (() -> Unit)? = null

    /** Режим сети, Private DNS, результаты проверки DNS и подсказка пользователю. */
    @Volatile var ipMode: String = ""
    @Volatile var privateDns: String = ""
    @Volatile var dnsInfo: String = ""
    @Volatile var tunInfo: String = ""
    @Volatile var quicInfo: String = ""
    @Volatile var udpInfo: String = ""
    @Volatile var mtuInfo: String = ""
    @Volatile var blockInfo: String = ""
    @Volatile var ipBlocked: Boolean = false
    @Volatile var hint: String = ""

    @Volatile var checks: List<CheckResult> = emptyList()
    @Volatile var checksAt: Long = 0L
    @Volatile var strategyId: String = ""
    @Volatile var lastRecovery: String = ""
    @Volatile var recoveries: Int = 0
    @Volatile var manualChecks: String = ""
    @Volatile var crash: String? = null
    val strategies = java.util.concurrent.CopyOnWriteArrayList<StrategyResult>()

    fun addStrategy(r: StrategyResult) {
        strategies.add(r)
        while (strategies.size > 60) strategies.removeAt(0)
    }

    /** Последняя причина сбоя: какой компонент и что именно случилось. */
    @Volatile
    var lastError: String = ""

    val components = java.util.concurrent.ConcurrentHashMap<String, Comp>()
    private val events = java.util.ArrayDeque<String>()
    private val fmt = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.ROOT)

    fun set(s: State, d: String = "") {
        state = s
        detail = d
        listener?.invoke()
    }

    /** Меняет только подробности (для регулярного обновления), без записи в журнал. */
    fun comp(name: String, ok: Boolean?, note: String = "") {
        val prev = components[name]
        components[name] = Comp(ok, note)
        if (prev?.ok != ok && ok == false) event("$name: $note")
    }

    fun event(msg: String) {
        synchronized(events) {
            events.addLast(fmt.format(java.util.Date()) + " " + msg)
            while (events.size > 60) events.removeFirst()
        }
    }

    fun events(): List<String> = synchronized(events) { events.toList() }

    fun fail(msg: String) {
        lastError = msg
        event("ОШИБКА: $msg")
    }

    /** Сбрасывает данные прошлого запуска. */
    fun reset() {
        components.clear()
        lastError = ""
        ipMode = ""
        privateDns = ""
        dnsInfo = ""
        tunInfo = ""
        quicInfo = ""
        udpInfo = ""
        mtuInfo = ""
        blockInfo = ""
        ipBlocked = false
        checks = emptyList()
        checksAt = 0L
        strategyId = ""
        lastRecovery = ""
        recoveries = 0
        strategies.clear()
        hint = ""
    }
}

/** Записывает причину сбоя в файл, чтобы при следующем запуске показать её на экране. */
object CrashLog {
    private var installed = false

    @Synchronized
    fun install(ctx: Context) {
        if (installed) return
        installed = true
        val file = File(ctx.filesDir, "crash.txt")
        val prev = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                file.writeText(Log.getStackTraceString(e))
            } catch (x: Throwable) {
                // записать не удалось, ничего не поделать
            }
            prev?.uncaughtException(t, e)
        }
    }

    /** Возвращает текст прошлого сбоя (первые строки) и удаляет файл. */
    fun take(ctx: Context): String? {
        val file = File(ctx.filesDir, "crash.txt")
        if (!file.exists()) return null
        val text = try {
            file.readText().lines().take(14).joinToString("\n")
        } catch (x: Throwable) {
            null
        }
        file.delete()
        return text
    }
}
