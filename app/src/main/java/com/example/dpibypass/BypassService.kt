package com.example.dpibypass

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import hev.htproxy.TProxyService
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.net.Socket
import java.net.URL

/**
 * Схема работы:
 *   приложения ТВ -> tun (VpnService) -> hev-socks5-tunnel -> tpws (SOCKS5, 127.0.0.1) -> интернет
 *
 * Свой процесс приложения (а значит и tpws) в VPN не попадает: он либо не в списке разрешённых, либо исключён через addDisallowedApplication,
 * поэтому исходящие соединения tpws не зацикливаются обратно в tun.
 */
class BypassService : VpnService() {

    companion object {
        const val ACTION_START = "com.example.dpibypass.START"
        const val ACTION_STOP = "com.example.dpibypass.STOP"
        const val ACTION_NEXT = "com.example.dpibypass.NEXT"

        /** Экран диагностики просит внепланово перепроверить ресурсы. */
        @Volatile var diagRequested = false

        private const val MAX_RECOVERIES = 6
        private const val RECOVERY_WINDOW_MS = 10 * 60_000L

        private const val TAG = "DpiBypass"
        private const val CHANNEL = "bypass"
        private const val NOTIF_ID = 1
        private const val WATCHDOG_MS = 45_000L
        private const val NET_DEBOUNCE_MS = 4_000L

        // Для выбора стратегии важно, чтобы открывались и сайт, и видеосервер YouTube.
        // Подходит любой HTTP-ответ: нам важно, что TLS-соединение вообще установилось.
        private val TARGETS = listOf(
            Target("www.youtube.com", "https://www.youtube.com/generate_204", true),
            Target("youtube.com", "https://youtube.com/generate_204", true),
            Target("redirector.googlevideo.com", "https://redirector.googlevideo.com/generate_204", true),
            Target("youtubei.googleapis.com", "https://youtubei.googleapis.com/generate_204", true),
            // googlevideo.com сам по себе страницу может не отдавать: учитывается только для информации
            Target("googlevideo.com", "https://googlevideo.com/generate_204", false),
            // контроль: если не открывается и он, проблема в самой цепочке или сети, а не в блокировке YouTube
            Target("www.google.com", "https://www.google.com/generate_204", false)
        )
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile private var stopFlag = false
    @Volatile private var nextRequested = false
    @Volatile private var fatalError: String? = null
    @Volatile private var worker: Thread? = null

    private var tpws: Process? = null
    private var front: SocksFront? = null
    private val tpwsTail = java.util.ArrayDeque<String>()
    private var tun: ParcelFileDescriptor? = null
    private var tunnelUp = false
    private var lastLaunchError = ""

    // Режим сети и слежение за сменой подключения
    @Volatile private var ipMode = IpMode.COMPAT
    @Volatile private var mtu = 1500
    @Volatile private var activeIdx = -1
    @Volatile private var otherVpnAtStart = false

    /** Есть ли уже подключённая сеть VPN (другое приложение). Проверяется до создания нашего туннеля. */
    @Suppress("DEPRECATION")
    private fun otherVpnActive(): Boolean = try {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    } catch (e: Exception) {
        false
    }
    private val recoveries = java.util.ArrayDeque<Long>()
    @Volatile private var netChangedAt = 0L
    @Volatile private var netStartedAt = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNet: Network? = null

    override fun onCreate() {
        super.onCreate()
        CrashLog.install(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> requestStop()
            ACTION_NEXT -> nextRequested = true
            else -> begin()
        }
        // Если система убила сервис, она запустит его снова (intent будет null: тогда просто стартуем)
        return START_STICKY
    }

    override fun onRevoke() {
        // Систему VPN у нас забрал другой клиент: на ТВ одновременно работает только один VPN
        fatalError = "VPN Service: другой VPN-клиент отключил обход (на ТВ может работать только один VPN)"
        Status.fail(fatalError!!)
        requestStop()
    }

    override fun onDestroy() {
        stopFlag = true
        worker?.interrupt()
        super.onDestroy()
    }

    // ---------- запуск и остановка ----------

    private fun begin() {
        // startForeground нужно вызвать сразу после startForegroundService, иначе система убьёт сервис
        startForeground(NOTIF_ID, buildNotification())
        if (worker?.isAlive == true || Status.state == State.STOPPING) return
        stopFlag = false
        fatalError = null
        Status.reset()
        Status.event("запуск")
        recoveries.clear()
        Status.set(State.STARTING, "запуск компонентов")
        val t = Thread({ runLoop() }, "bypass-worker")
        worker = t
        t.start()
    }

    private fun requestStop() {
        getSharedPreferences("bypass", MODE_PRIVATE).edit().putBoolean("was_on", false).apply()
        val t = worker
        stopFlag = true
        Status.set(State.STOPPING)
        if (t != null && t.isAlive) {
            t.interrupt() // runLoop сам вызовет teardown() в finally
        } else {
            Thread({ teardown() }, "bypass-stop").start()
        }
    }

    private fun teardown() {
        unwatchNetwork()
        stopTpws()
        front?.stop()
        front = null
        stopTunnel()
        val err = fatalError
        Status.comp("SOCKS5", null, "остановлен")
        Status.comp("tpws", null, "остановлен")
        mainHandler.post {
            stopForeground(true)
            stopSelf()
            Status.set(if (err != null) State.ERROR else State.OFF, err ?: "")
        }
    }

    /** Останавливает hev и закрывает tun. Безопасно вызывать повторно. */
    private fun stopTunnel() {
        try {
            if (tunnelUp || TProxyService.TProxyIsRunning()) {
                val ok = TProxyService.TProxyStopService()
                if (!ok) Status.event("TProxyStopService вернул false")
            }
        } catch (e: Throwable) {
            Log.w(TAG, "TProxyStopService", e)
            Status.event("остановка hev: $e")
        }
        tunnelUp = false
        try {
            tun?.close()
        } catch (e: Exception) {
            Log.w(TAG, "tun close", e)
        }
        tun = null
        Status.comp("HEV Tunnel", null, "остановлен")
        Status.comp("TUN", null, "остановлен")
        Status.comp("VPN Service", null, "остановлен")
    }

    // ---------- основной цикл ----------

    private fun runLoop() {
        try {
            val prefs = getSharedPreferences("bypass", MODE_PRIVATE)
            checkNative()
            otherVpnAtStart = otherVpnActive()
            Status.set(State.NETCHECK, "проверяю сеть и DNS")
            analyzeNetwork()
            watchNetwork()
            front = SocksFront(Strategies.PORT, Strategies.TPWS_PORT).also {
                it.allowV6 = ipMode == IpMode.DUAL
                it.start()
            }
            Status.comp("SOCKS5", true, "порт ${Strategies.PORT}")
            var noStrategy = 0
            while (!stopFlag) {
                val idx = findWorkingStrategy(prefs.getInt("last2", 0))
                if (idx < 0) {
                    if (stopFlag) break
                    // Без интернета подбирать нечего: ждём, это не считается неудачей подбора
                    if (!Net.internetOk()) {
                        waitForInternet()
                        continue
                    }
                    if (++noStrategy >= (if (Status.ipBlocked) 2 else 3)) {
                        throw IllegalStateException(
                            (if (Status.ipBlocked) "провайдер блокирует YouTube по IP, tpws не поможет. " else "") +
                                "ни один из ${Strategies.ALL.size} вариантов обхода не открыл YouTube, хотя интернет есть: " + failReason(Status.checks)
                        )
                    }
                    val why = if (lastLaunchError.isEmpty()) "" else " ($lastLaunchError)"
                    Status.set(State.RECOVERING, "ничего не подошло$why, повтор через 20 с ($noStrategy из ${if (Status.ipBlocked) 2 else 3})")
                    Thread.sleep(20_000)
                    continue
                }
                noStrategy = 0
                prefs.edit().putInt("last2", idx).apply()
                if (!tunnelUp) {
                    Status.set(State.TUNNEL, "создаю туннель")
                    try {
                        startTunnelProfiled()
                    } catch (e: IllegalStateException) {
                        // Одна повторная попытка: первый запуск может не получиться из-за гонки с системой
                        if (e.message?.startsWith("VPN Service") == true) throw e
                        Status.event("повтор запуска туннеля: ${e.message}")
                        Thread.sleep(1500)
                        startTunnelProfiled()
                    }
                    Status.set(State.YTCHECK, "проверяю YouTube через туннель")
                    if (!verifyTunnel()) {
                        Status.fail("проверка YouTube после запуска туннеля не прошла: " + failReason(Status.checks))
                        recover(Status.lastError)
                        continue
                    }
                }
                val total = Strategies.ALL.size
                var base = "вариант ${idx + 1} из $total\n${Strategies.ALL[idx].title}"
                Status.lastError = ""
                prefs.edit().putBoolean("was_on", true).apply()
                Status.set(State.ON, base + diag())

                // Пока работает, раз в WATCHDOG_MS проверяем связь. Если пользователь нажал
                // «Другой вариант», переходим к следующему вручную и автоподбор больше не вмешивается.
                var current = idx
                var manual = false
                var fails = 0
                var waited = 0L
                var ticks = 0
                var planned = false
                while (!stopFlag) {
                    Thread.sleep(500)
                    waited += 500
                    if (nextRequested) {
                        nextRequested = false
                        manual = true
                        current = (current + 1) % total
                        val ok = try {
                            startTpws(Strategies.ALL[current])
                        } catch (e: IOException) {
                            false
                        }
                        prefs.edit().putInt("last2", current).apply()
                        val head = "вручную: вариант ${current + 1} из $total"
                        val tail = if (ok) "" else "\n(этот вариант не запустился, нажмите ещё раз)"
                        base = "$head\n${Strategies.ALL[current].title}$tail"
                        Status.set(State.ON, base + diag())
                        waited = 0
                        fails = 0
                        continue
                    }
                    ticks++
                    if (diagRequested) {
                        diagRequested = false
                        check()
                        health(withDns = true)
                        Status.set(State.ON, base + diag())
                    }
                    if (ticks % 4 == 0) Status.set(State.ON, base + diag())
                    // Раз в 5 секунд проверяем, живы ли все компоненты; раз в 30 секунд ещё и DNS
                    if (ticks % 10 == 0) {
                        val failed = health(withDns = ticks % 60 == 0)
                        if (failed != null) {
                            Status.fail(failed)
                            repair(failed)
                            break
                        }
                    }
                    val ch = netChangedAt
                    if (ch != 0L && System.currentTimeMillis() - ch >= NET_DEBOUNCE_MS) {
                        netChangedAt = 0L
                        if (onNetworkChanged()) {
                            planned = true // изменился состав маршрутов: туннель пересоздаётся, это не сбой
                            break
                        }
                        if (!manual) {
                            Status.set(State.ON, "сеть изменилась, проверяю связь\n" + base + diag())
                            if (!check()) {
                                Status.fail("после смены сети YouTube не открывается: " + failReason(Status.checks))
                                break
                            }
                        }
                        waited = 0
                        continue
                    }
                    if (manual || waited < WATCHDOG_MS) continue
                    waited = 0
                    if (check()) {
                        fails = 0
                    } else if (++fails >= 2) {
                        Status.fail("связь пропала: " + failReason(Status.checks))
                        break
                    }
                }
                if (!stopFlag) {
                    if (planned) {
                        Status.set(State.NETCHECK, "сеть изменилась, перестраиваю туннель")
                    } else {
                        recover(Status.lastError.ifEmpty { "связь пропала" })
                    }
                }
            }
        } catch (e: InterruptedException) {
            Log.i(TAG, "stopped")
        } catch (e: Throwable) {
            Log.e(TAG, "fatal", e)
            fatalError = e.message ?: e.toString()
            Status.fail(fatalError!!)
        } finally {
            teardown()
        }
    }

    private fun stratId(i: Int) = "S" + (i + 1).toString().padStart(2, '0')

    /**
     * Перебирает стратегии, начиная с последней рабочей. Для каждой записывается идентификатор, параметры,
     * результат, время и причина отказа. Успешной считается стратегия, при которой открываются обязательные ресурсы.
     * Если tpws уже работает с нужной стратегией, сначала просто проверяется связь: перезапуск не нужен.
     * Возвращает индекс или -1.
     */
    private fun findWorkingStrategy(first: Int): Int {
        val n = Strategies.ALL.size
        val start = first.coerceIn(0, n - 1)
        if (activeIdx == start && tpws?.alive() == true && portOpen()) {
            Status.set(State.SEARCHING, "проверяю текущий вариант без перезапуска")
            val t0 = System.currentTimeMillis()
            if (check()) {
                Status.addStrategy(StrategyResult(stratId(start), Strategies.ALL[start].args, true, System.currentTimeMillis() - t0, "без перезапуска"))
                Status.strategyId = stratId(start)
                return start
            }
        }
        val order = listOf(start) + (0 until n).filter { it != start }
        for ((k, idx) in order.withIndex()) {
            if (stopFlag) return -1
            Status.set(State.SEARCHING, "пробую вариант ${k + 1} из $n")
            val t0 = System.currentTimeMillis()
            var reason = ""
            val started = try {
                startTpws(Strategies.ALL[idx])
            } catch (e: IOException) {
                lastLaunchError = e.message ?: "не удалось запустить tpws"
                reason = "tpws не запустился: $lastLaunchError"
                Log.w(TAG, "launch failed", e)
                false
            }
            var ok = false
            if (started) {
                ok = check()
                if (!ok) reason = failReason(Status.checks)
            } else if (reason.isEmpty()) {
                reason = "tpws завершился при запуске" + tpwsReason()
            }
            Status.addStrategy(StrategyResult(stratId(idx), Strategies.ALL[idx].args, ok, System.currentTimeMillis() - t0, reason))
            if (ok) {
                Log.i(TAG, "strategy ${idx + 1}: ${Strategies.ALL[idx].title}")
                activeIdx = idx
                Status.strategyId = stratId(idx)
                return idx
            }
            stopTpws()
        }
        return -1
    }

    // ---------- восстановление ----------

    /** Ждёт, пока в сети снова появится интернет. Время ожидания не считается неудачей. */
    private fun waitForInternet() {
        var n = 0
        while (!stopFlag) {
            Status.set(State.RECOVERING, "нет интернета, жду подключения (${n * 3} с)")
            if (Net.internetOk()) {
                Status.event("интернет вернулся")
                return
            }
            Thread.sleep(3000)
            n++
        }
    }

    /**
     * Автоматическое восстановление: определяем причину, ждём интернет, соблюдаем лимит перезапусков и
     * растущую паузу (2, 4, 8... до 30 с), затем проверяем DNS, SOCKS5 и TUN и перезапускаем только то,
     * что не работает. YouTube после этого перепроверяет основной цикл (при необходимости подбирает стратегию заново).
     * Если лимит исчерпан, бросает исключение: приложение показывает «Ошибка», а не крутится бесконечно.
     */
    private fun recover(reason: String) {
        val stamp = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.ROOT).format(java.util.Date())
        Status.lastRecovery = "$stamp $reason"
        Status.set(State.RECOVERING, "восстановление: $reason")
        if (!Net.internetOk()) waitForInternet()
        if (stopFlag) return

        val now = System.currentTimeMillis()
        while (recoveries.isNotEmpty() && now - recoveries.first > RECOVERY_WINDOW_MS) recoveries.removeFirst()
        if (recoveries.size >= MAX_RECOVERIES) {
            throw IllegalStateException(
                "слишком много автоматических перезапусков ($MAX_RECOVERIES за ${RECOVERY_WINDOW_MS / 60_000} минут). Последняя причина: $reason"
            )
        }
        recoveries.addLast(now)
        Status.recoveries = recoveries.size
        val delay = minOf(2000L shl (recoveries.size - 1), 30_000L)
        Status.set(State.RECOVERING, "повтор через ${delay / 1000} с: $reason")
        Thread.sleep(delay)

        // 1. DNS: забываем старые ответы. 2. SOCKS5. 3. TUN и остальные компоненты.
        Dns.flush()
        front?.flushCache()
        if (!socksAlive()) repair("SOCKS5: не отвечает")
        if (tunnelUp) {
            val bad = health(withDns = true)
            if (bad != null) {
                Status.event("восстановление: $bad")
                repair(bad)
            }
        }
        Status.event("восстановление: компоненты проверены, проверяю YouTube")
    }

    // ---------- диагностика для экрана ----------

    private fun kb(v: Long): String = if (v < 1024) "$v Б" else "${v / 1024} КБ"

    /** Последние интересные строки журнала туннеля (ошибки, DNS), иначе просто последние. */
    private fun hevTail(): List<String> {
        return try {
            val f = hevLog()
            if (!f.exists()) return emptyList()
            java.io.RandomAccessFile(f, "r").use { raf ->
                val len = raf.length()
                val size = minOf(len, 12_000L).toInt()
                val buf = ByteArray(size)
                raf.seek(len - size)
                raf.readFully(buf)
                val lines = String(buf, Charsets.UTF_8).lines().filter { it.isNotBlank() }.map { it.trim().takeLast(80) }
                val keys = listOf("fail", "error", "err", "refus", "timeout", "reset", "unreach", "dns", "drop")
                val hot = lines.filter { l -> keys.any { l.lowercase().contains(it) } }
                (if (hot.isNotEmpty()) hot else lines).takeLast(5)
            }
        } catch (e: Throwable) {
            emptyList()
        }
    }

    private fun diag(): String {
        val sb = StringBuilder()
        sb.append("\nAndroid ${Build.VERSION.RELEASE}, ${Build.MODEL}")
        try {
            val st = TProxyService.TProxyGetStats()
            if (st != null && st.size >= 4) {
                sb.append("\ntx: ${st[0]} пак., ${kb(st[1])}; rx: ${st[2]} пак., ${kb(st[3])}")
            }
        } catch (e: Throwable) {
            sb.append("\nстатистика туннеля недоступна")
        }
        synchronized(tpwsTail) {
            for (l in tpwsTail.toList().takeLast(2)) sb.append("\ntpws: ").append(l)
        }
        front?.let {
            sb.append("\nфасад: принято ${it.accepted.get()}, IPv6 отклонено ${it.v6Rejected.get()}, ")
            sb.append("DNS-ошибок ${it.dnsFailed.get()}, ошибок tpws ${it.upstreamFailed.get()}")
            val dn = it.dnsFails()
            if (dn.isNotEmpty()) sb.append("\nнет DNS: ").append(dn.joinToString(", "))
            for (l in it.liveSummary()) sb.append("\nоткрыто: ").append(l)
            for (l in it.recent()) sb.append("\nитог: ").append(l)
        }
        for (l in hevTail().takeLast(1)) sb.append("\nhev: ").append(l)
        return sb.toString()
    }

    // ---------- tpws ----------

    /** Запускает tpws с подробным журналом; если такой флаг не поддержан, повторяет без него. */
    private fun startTpws(s: Strategy): Boolean {
        if (launchTpws(s, true)) return true
        val dead = tpws?.alive() != true
        return if (dead && !stopFlag) launchTpws(s, false) else false
    }

    private fun launchTpws(s: Strategy, debug: Boolean): Boolean {
        stopTpws()
        synchronized(tpwsTail) { tpwsTail.clear() }
        val bin = File(applicationInfo.nativeLibraryDir, "libtpws.so")
        if (!bin.exists()) throw IllegalStateException("в приложении нет libtpws.so (нативная сборка не выполнена)")

        val cmd = ArrayList<String>()
        cmd += bin.absolutePath
        cmd += listOf("--socks", "--port=${Strategies.TPWS_PORT}", "--bind-addr=127.0.0.1")
        if (debug) cmd += "--debug=1"
        cmd += s.args

        val p = ProcessBuilder(cmd).redirectErrorStream(true).start()
        tpws = p
        Thread {
            try {
                p.inputStream.bufferedReader().forEachLine {
                    Log.d(TAG, "tpws: $it")
                    synchronized(tpwsTail) {
                        tpwsTail.addLast(it.take(80))
                        while (tpwsTail.size > 6) tpwsTail.removeFirst()
                    }
                }
            } catch (e: Exception) {
                Log.d(TAG, "tpws log closed")
            }
        }.apply { isDaemon = true }.start()

        repeat(20) {
            if (!p.alive()) {
                Status.comp("tpws", false, "завершился при запуске" + tpwsReason())
                return false
            }
            if (portOpen()) {
                Status.comp("tpws", true, "порт ${Strategies.TPWS_PORT}")
                return true
            }
            Thread.sleep(100)
        }
        Status.comp("tpws", false, "не открыл порт ${Strategies.TPWS_PORT}")
        return false
    }

    private fun stopTpws() {
        activeIdx = -1
        tpws?.destroy()
        tpws = null
    }

    private fun Process.alive(): Boolean =
        try {
            exitValue()
            false
        } catch (e: IllegalThreadStateException) {
            true
        }

    private fun portOpen(): Boolean =
        try {
            Socket().use { it.connect(InetSocketAddress("127.0.0.1", Strategies.TPWS_PORT), 200) }
            true
        } catch (e: Exception) {
            false
        }

    // ---------- проверка доступности YouTube через tpws ----------

    /**
     * Проверяет все ресурсы параллельно через локальный SOCKS5. Подходит любой HTTP-ответ: важно, что
     * соединение и TLS установились. Результаты сохраняются для экрана диагностики.
     * Возвращает true, если открылись все обязательные ресурсы.
     */
    private fun check(): Boolean {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", Strategies.PORT))
        val out = arrayOfNulls<CheckResult>(TARGETS.size)
        val threads = TARGETS.mapIndexed { i, t ->
            Thread { out[i] = reach(t, proxy) }.also {
                it.isDaemon = true
                it.start()
            }
        }
        for (th in threads) th.join(9000)
        val res = TARGETS.mapIndexed { i, t -> out[i] ?: CheckResult(t.host, t.required, false, "нет ответа", 9000) }
        Status.checks = res
        Status.checksAt = System.currentTimeMillis()
        return res.filter { it.required }.all { it.ok }
    }

    private fun failReason(res: List<CheckResult>): String {
        val bad = res.filter { it.required && !it.ok }
        return if (bad.isEmpty()) "нет данных" else bad.joinToString("; ") { "${it.name}: ${it.note}" }
    }

    private fun reach(t: Target, proxy: Proxy): CheckResult {
        val t0 = System.currentTimeMillis()
        return try {
            val c = URL(t.url).openConnection(proxy) as HttpURLConnection
            c.connectTimeout = 5000
            c.readTimeout = 5000
            c.instanceFollowRedirects = false
            val code = c.responseCode
            c.disconnect()
            CheckResult(t.host, t.required, code > 0, "HTTP $code", System.currentTimeMillis() - t0)
        } catch (e: Exception) {
            CheckResult(t.host, t.required, false, classify(e), System.currentTimeMillis() - t0)
        }
    }

    private fun classify(e: Exception): String = when (e) {
        is java.net.SocketTimeoutException -> "таймаут"
        is java.net.UnknownHostException -> "нет DNS"
        is javax.net.ssl.SSLException -> "ошибка TLS: " + (e.message ?: "").take(50)
        is java.net.ConnectException -> "отказ соединения"
        is java.net.SocketException -> "обрыв: " + (e.message ?: "").take(50)
        else -> e.javaClass.simpleName
    }

    // ---------- tun + hev-socks5-tunnel ----------

    private fun hevLog() = File(filesDir, "hev.log")

    /**
     * Создаёт tun и запускает hev. Состояние «туннель работает» ставится только после того,
     * как hev подтвердил запуск, процесс остался живым, а tun виден в системе.
     * При любой ошибке всё откатывается и выбрасывается исключение с понятной причиной.
     */
    private fun startTunnel() {
        hevLog().delete()
        val cfg = File(filesDir, "hev.yml")
        // DNS запросы приложений перехватывает mapdns внутри hev-socks5-tunnel:
        // приложению возвращается «фиктивный» IP, а в SOCKS5 уходит имя домена,
        // и разрешает его уже tpws. UDP (QUIC) не поддерживается, поэтому YouTube
        // переключается на TCP.
        // IPv6 добавляется в туннель, если он есть в сети (режимы «IPv4 + IPv6» и «Совместимый»):
        // иначе IPv6-трафик пошёл бы мимо VPN. В режиме «IPv4» IPv6 в сети нет, и маршрут не нужен.
        val v6 = ipMode != IpMode.V4
        val yaml = ArrayList<String>()
        yaml += "tunnel:"
        yaml += "  mtu: $mtu"
        yaml += "  ipv4: 198.18.0.1"
        if (v6) yaml += "  ipv6: 'fc00::1'"
        yaml += "socks5:"
        yaml += "  port: ${Strategies.PORT}"
        yaml += "  address: 127.0.0.1"
        yaml += "  udp: 'udp'"
        // DNS запросы приложений перехватывает mapdns внутри hev: приложению возвращается «фиктивный» IP,
        // а в SOCKS5 уходит имя домена, и разрешает его уже фасад.
        yaml += "mapdns:"
        yaml += "  address: 198.18.0.2"
        yaml += "  port: 53"
        yaml += "  network: 100.64.0.0"
        yaml += "  netmask: 255.192.0.0"
        yaml += "  cache-size: 10000"
        yaml += "misc:"
        yaml += "  task-stack-size: 24576"
        yaml += "  log-file: ${hevLog().absolutePath}"
        yaml += "  log-level: debug"
        cfg.writeText(yaml.joinToString("\n") + "\n")

        val builder = Builder()
            .setSession("Обход блокировок")
            .setMtu(mtu)
            .addAddress("198.18.0.1", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")
        if (v6) {
            builder.addAddress("fc00::1", 128)
            builder.addRoute("::", 0)
        }
        builder.addDisallowedApplication(packageName)

        val pfd = builder.establish()
        if (pfd == null) {
            Status.comp("VPN Service", false, "система не выдала tun (нет разрешения на VPN)")
            throw IllegalStateException("VPN Service: не получено разрешение на VPN")
        }
        tun = pfd
        Status.comp("VPN Service", true, "tun создан")

        val started = try {
            TProxyService.TProxyStartService(cfg.absolutePath, pfd.fd)
        } catch (e: Throwable) {
            abortTunnel("HEV Tunnel", "вызов TProxyStartService упал: $e")
        }
        if (!started) abortTunnel("HEV Tunnel", "TProxyStartService вернул false" + hevReason())

        // hev стартует в отдельном потоке: ждём подтверждения и убеждаемся, что он не упал сразу
        var running = false
        for (i in 0 until 30) {
            if (TProxyService.TProxyIsRunning()) {
                running = true
                break
            }
            Thread.sleep(100)
        }
        if (!running) abortTunnel("HEV Tunnel", "поток hev не запустился" + hevReason())
        Thread.sleep(700)
        if (!TProxyService.TProxyIsRunning()) abortTunnel("HEV Tunnel", "hev завершился сразу после запуска" + hevReason())
        Status.comp("HEV Tunnel", true, "работает")

        val iface = tunIface()
        if (iface == false && !vpnNetworkPresent()) abortTunnel("TUN", "интерфейс tun не появился в системе")
        Status.comp("TUN", iface, if (iface == true) "198.18.0.1 активен" else "список интерфейсов недоступен")

        tunnelUp = true
        Status.event("туннель запущен")
    }

    /**
     * Подбор MTU. Порядок: сохранённое с прошлого раза значение, затем стандартный профиль (1500),
     * совместимый (1280) и расширенный (8500, последним: он подходит не всем сетям и телевизорам).
     * Профиль принимается, если туннель поднялся и нет признаков фрагментации; удачное значение запоминается.
     */
    private fun startTunnelProfiled() {
        val prefs = getSharedPreferences("bypass", MODE_PRIVATE)
        val order = listOf(prefs.getInt("mtu", 1500), 1500, 1280, 8500).distinct()
        var lastWhy = ""
        for (m in order) {
            mtu = m
            try {
                startTunnel()
            } catch (e: IllegalStateException) {
                if (e.message?.startsWith("VPN Service") == true) throw e
                lastWhy = e.message ?: "ошибка запуска"
                Status.event("MTU $m: $lastWhy")
                continue
            }
            val why = mtuProblems(m)
            if (why == null) {
                prefs.edit().putInt("mtu", m).apply()
                Status.mtuInfo = "$m (${mtuName(m)}), проверен"
                Status.event("MTU $m принят")
                return
            }
            lastWhy = why
            Status.event("MTU $m отклонён: $why")
            stopTunnel()
        }
        throw IllegalStateException("HEV Tunnel: туннель не работает ни с одним профилем MTU ($lastWhy)")
    }

    private fun mtuName(m: Int) = when (m) {
        1280 -> "совместимый"
        1500 -> "стандартный"
        8500 -> "расширенный"
        else -> "особый"
    }

    /**
     * Проверка профиля MTU: трафик через tun (если система позволяет приложению), живость hev
     * и признаки фрагментации в журнале hev. Возвращает причину отказа или null.
     * Для самого маленького профиля признаки фрагментации не учитываются: меньше уже некуда.
     */
    private fun mtuProblems(m: Int): String? {
        val p = Net.tunProbe(this)
        Status.tunInfo = p.note
        if (p.ok == false) return "проба через туннель не прошла (${p.note})"
        Thread.sleep(1500)
        if (!TProxyService.TProxyIsRunning()) return "hev остановился после запуска" + hevReason()
        if (m > 1280) {
            val frag = Regex("too big|too large|fragment|message too long|EMSGSIZE", RegexOption.IGNORE_CASE)
            val line = hevTail().lastOrNull { frag.containsMatchIn(it) }
            if (line != null) return "признаки фрагментации в журнале hev: $line"
        }
        return null
    }

    /** Откатывает частично созданный туннель и сообщает, какой компонент не запустился. */
    private fun abortTunnel(component: String, why: String): Nothing {
        Status.comp(component, false, why)
        stopTunnel()
        throw IllegalStateException("$component: $why")
    }

    /** Причина падения hev из его журнала (последняя строка с ошибкой), если она есть. */
    private fun hevReason(): String {
        val l = hevTail().lastOrNull() ?: return ""
        return " (hev: $l)"
    }

    /**
     * Виден ли tun в системе: true, если есть интерфейс tun* или адрес 198.18.0.1;
     * false, если список интерфейсов прочитан и tun в нём нет; null, если прочитать не удалось
     * (на новых версиях Android доступ к списку интерфейсов ограничен).
     */
    private fun tunIface(): Boolean? = try {
        val all = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
        if (all.isEmpty()) {
            null
        } else {
            all.any { ni ->
                ni.isUp && (ni.name.startsWith("tun") ||
                    ni.inetAddresses.toList().any { it.hostAddress == "198.18.0.1" })
            }
        }
    } catch (e: Exception) {
        null
    }

    /** Есть ли в системе сеть VPN (то есть наш tun действительно подключён как сеть). */
    private fun vpnNetworkPresent(): Boolean = try {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        @Suppress("DEPRECATION")
        cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    } catch (e: Exception) {
        true // не смогли спросить систему: не считаем это сбоем
    }

    /** Загружается ли нативная библиотека hev на этом устройстве. Иначе сразу понятная ошибка. */
    private fun checkNative() {
        val abi = Build.SUPPORTED_ABIS.joinToString()
        try {
            TProxyService.TProxyIsRunning()
            Status.comp("HEV Tunnel", null, "библиотека загружена")
        } catch (e: Throwable) {
            Status.comp("HEV Tunnel", false, "библиотека не загрузилась (ABI устройства: $abi): $e")
            throw IllegalStateException("HEV Tunnel: нативная библиотека не загрузилась на ABI $abi")
        }
        if (!File(applicationInfo.nativeLibraryDir, "libtpws.so").exists()) {
            Status.comp("tpws", false, "libtpws.so нет в APK для ABI $abi")
            throw IllegalStateException("tpws: в приложении нет libtpws.so для ABI $abi")
        }
    }

    // ---------- сеть, DNS и режим IPv4/IPv6 ----------

    /** Определяет режим сети, Private DNS и состояние DNS. Результат показывается на экране. */
    private fun analyzeNetwork() {
        val snap = Net.snapshot(this)
        val (mode, why) = Net.chooseMode(snap)
        ipMode = mode
        Status.ipMode = "${mode.title} ($why)"
        Status.privateDns = snap?.privateDns ?: "неизвестно"

        val hints = ArrayList<String>()
        if (snap?.privateStrict == true) {
            hints += "Включён строгий «Частный DNS» (${snap?.privateDns}): запросы приложений могут идти мимо обхода. " +
                "Отключите: Настройки ТВ → Сеть и интернет → Частный DNS → Отключено."
        }
        val d = Net.dnsCheck()
        Status.dnsInfo = d.lines.joinToString("\n")
        Status.comp("DNS", d.ok, if (d.ok) "имена разрешаются" else "не разрешаются")
        if (d.poisoned) hints += "Провайдер подменяет DNS-ответы. Приложение использует публичные DNS напрямую, но если это не помогает, смените DNS в роутере."
        if (otherVpnAtStart) hints += "Был активен другой VPN: он отключён, пока работает обход."
        if (snap != null && !snap.validated) hints += "Система считает, что в сети нет выхода в интернет."
        Status.hint = hints.joinToString("\n")
        Status.event("режим сети: ${mode.title} ($why); Private DNS: ${Status.privateDns}")

        // QUIC: есть ли проблема с UDP/443 у провайдера (внутри VPN UDP/443 блокируется в любом случае)
        val q = Net.quicDirect()
        Status.quicInfo = q.note + "; внутри VPN UDP/443 блокируется, YouTube использует TCP"
        Status.event("QUIC напрямую: ${q.note}")

        // Тип блокировки без обхода: по IP или по SNI. Это сразу показывает, поможет ли tpws в этой сети
        val b = Net.blockCheck()
        Status.blockInfo = b.lines.joinToString("\n")
        Status.ipBlocked = b.ipBlock
        Status.event("тип блокировки: " + b.lines.joinToString("; "))
        if (b.ipBlock) {
            Status.hint = (Status.hint + "\nПровайдер блокирует YouTube на уровне IP: TCP не устанавливается даже напрямую. " +
                "Способ обхода через tpws здесь не поможет, нужен внешний сервер или VPN.").trim()
        }
    }

    /**
     * После создания туннеля: проверяет DNS через mapdns (если система позволяет приложению)
     * и работу IPv6 через обход. Если IPv6 не работает, переходит в совместимый режим.
     */
    private fun verifyTunnel(): Boolean {
        val p = Net.tunProbe(this)
        Status.tunInfo = p.note
        if (p.ok == false) {
            Status.event("DNS через туннель: ${p.note}")
            Status.hint = (Status.hint + "\n" + p.note).trim()
        }
        val https = checkUdp()
        if (ipMode == IpMode.DUAL && !Net.v6ViaFront()) {
            ipMode = IpMode.COMPAT
            front?.allowV6 = false
            Status.ipMode = "${IpMode.COMPAT.title} (IPv6 через обход не работает)"
            Status.event("IPv6 через обход не прошёл, режим: совместимый")
        }
        return https
    }

    /**
     * Самопроверка обработки UDP и повторная проверка HTTPS после неё: убеждаемся, что блокировка UDP/443
     * сработала, остальной UDP ретранслируется, а YouTube по TCP по-прежнему открывается.
     */
    private fun checkUdp(): Boolean {
        val f = front ?: return true
        val before = f.quicDropped.get()
        val u = Net.udpViaFront()
        Thread.sleep(200)
        val dropped = f.quicDropped.get() - before
        Status.udpInfo = u.note + if (dropped > 0) "; UDP/443 отбрасывается (контроль пройден)" else "; UDP/443 не отброшен, проверьте фасад"
        Status.event("UDP: ${Status.udpInfo}")
        val https = check()
        Status.event("HTTPS после настройки UDP: " + if (https) "работает" else "не прошёл")
        if (!https) Status.udpInfo += "; HTTPS после настройки UDP не прошёл"
        return https
    }

    /** Реакция на смену сети. Возвращает true, если туннель пришлось остановить для пересоздания. */
    private fun onNetworkChanged(): Boolean {
        Dns.flush()
        front?.flushCache()
        val old = ipMode
        analyzeNetwork()
        front?.allowV6 = ipMode == IpMode.DUAL
        // IPv6-маршрут в туннеле нужен в обоих режимах с IPv6; пересоздаём только при переходе IPv4 <-> IPv6
        val rebuild = (old == IpMode.V4) != (ipMode == IpMode.V4)
        if (rebuild) {
            Status.event("режим сети изменился: ${old.title} -> ${ipMode.title}, пересоздаю туннель")
            stopTunnel()
        }
        return rebuild
    }

    private fun watchNetwork() {
        try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            val cb = object : ConnectivityManager.NetworkCallback() {
                private fun changed(n: Network?) {
                    if (System.currentTimeMillis() - netStartedAt > 3000) netChangedAt = System.currentTimeMillis()
                    lastNet = n
                }

                override fun onAvailable(network: Network) = changed(network)
                override fun onLost(network: Network) = changed(null)
                override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) = changed(network)
            }
            netStartedAt = System.currentTimeMillis()
            cm.registerDefaultNetworkCallback(cb)
            netCallback = cb
        } catch (e: Throwable) {
            Log.w(TAG, "network callback", e)
        }
    }

    private fun unwatchNetwork() {
        try {
            val cb = netCallback ?: return
            (getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(cb)
        } catch (e: Throwable) {
            Log.w(TAG, "network callback off", e)
        }
        netCallback = null
    }

    // ---------- независимый контроль компонентов ----------

    /**
     * Проверяет все шесть компонентов и обновляет их состояние на экране.
     * Возвращает описание первого неисправного критического компонента или null, если всё живо.
     */
    private fun health(withDns: Boolean): String? {
        var bad: String? = null
        fun mark(name: String, ok: Boolean?, note: String, critical: Boolean = true) {
            Status.comp(name, ok, note)
            if (ok == false && critical && bad == null) bad = "$name: $note"
        }

        // Android VPN Service: у нас есть tun и система видит сеть VPN
        val tunOpen = tun != null
        mark("VPN Service", tunOpen && vpnNetworkPresent(),
            if (!tunOpen) "tun закрыт" else "система не видит сеть VPN")
        if (tunOpen && vpnNetworkPresent()) Status.comp("VPN Service", true, "активен")

        // TUN-интерфейс
        val iface = tunIface()
        mark("TUN", iface, critical = !vpnNetworkPresent(), note = if (iface == true) "активен" else if (iface == false) "интерфейс пропал" else "список интерфейсов недоступен")

        // hev-socks5-tunnel
        val hevOk = try {
            TProxyService.TProxyIsRunning()
        } catch (e: Throwable) {
            false
        }
        mark("HEV Tunnel", hevOk, if (hevOk) "работает" else "процесс туннеля завершился" + hevReason())

        // локальный SOCKS5 (фасад)
        val socksOk = socksAlive()
        mark("SOCKS5", socksOk, if (socksOk) "отвечает" else "не отвечает на порту ${Strategies.PORT}")

        // tpws
        val tpwsOk = tpws?.alive() == true && portOpen()
        mark("tpws", tpwsOk, if (tpwsOk) "работает" else "процесс завершился или порт закрыт" + tpwsReason())

        // DNS проверяем реже: запрос может занять до нескольких секунд
        if (withDns) {
            val dnsOk = Dns.resolveA("www.youtube.com") != null || try {
                InetAddress.getAllByName("www.youtube.com").isNotEmpty()
            } catch (e: Exception) {
                false
            }
            mark("DNS", dnsOk, if (dnsOk) "имена разрешаются" else "www.youtube.com не разрешается", critical = false)
        }
        return bad
    }

    /** Отвечает ли фасад как SOCKS5-сервер (рукопожатие без авторизации). */
    private fun socksAlive(): Boolean = try {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", Strategies.PORT), 500)
            s.soTimeout = 1000
            s.getOutputStream().write(byteArrayOf(5, 1, 0))
            s.getOutputStream().flush()
            val a = s.getInputStream().read()
            val b = s.getInputStream().read()
            a == 5 && b == 0
        }
    } catch (e: Exception) {
        false
    }

    private fun tpwsReason(): String {
        val l = synchronized(tpwsTail) { tpwsTail.lastOrNull() } ?: return ""
        return " (tpws: $l)"
    }

    /** Перезапускает только вышедший из строя компонент; остальное доделает основной цикл. */
    private fun repair(failed: String) {
        try {
            when {
                failed.startsWith("SOCKS5") -> {
                    front?.stop()
                    front = SocksFront(Strategies.PORT, Strategies.TPWS_PORT).also {
                        it.allowV6 = ipMode == IpMode.DUAL
                        it.start()
                    }
                    Status.comp("SOCKS5", true, "перезапущен")
                }
                failed.startsWith("HEV") || failed.startsWith("TUN") || failed.startsWith("VPN") ->
                    stopTunnel() // основной цикл создаст туннель заново
                else -> Unit // tpws основной цикл запустит при подборе стратегии
            }
        } catch (e: Exception) {
            Status.fail("не удалось перезапустить компонент: $e")
        }
    }

    // ---------- уведомление ----------

    private fun buildNotification(): Notification {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        val b = if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "Обход блокировок", NotificationManager.IMPORTANCE_LOW)
            )
            Notification.Builder(this, CHANNEL)
        } else {
            Notification.Builder(this)
        }
        return b.setContentTitle("Обход блокировок включён")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }
}

private class Target(val host: String, val url: String, val required: Boolean)
