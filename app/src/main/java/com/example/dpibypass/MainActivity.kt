package com.example.dpibypass

import android.app.Activity
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.TextView

/** Один экран: большая кнопка «Включить / Выключить» и строка состояния. */
class MainActivity : Activity() {

    private lateinit var button: Button
    private lateinit var next: Button
    private lateinit var status: TextView
    private lateinit var stateLabel: TextView
    private lateinit var stateHint: TextView
    private lateinit var topState: TextView
    private lateinit var infoHeader: TextView
    private lateinit var infoContent: android.view.View
    private var infoExpanded = true
    private var statePulse: ObjectAnimator? = null
    private var lastCrash: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CrashLog.install(applicationContext)
        lastCrash = CrashLog.take(this)
        if (lastCrash != null) Status.crash = lastCrash
        setContentView(R.layout.activity_main)
        button = findViewById(R.id.toggle)
        next = findViewById(R.id.next)
        status = findViewById(R.id.status)
        stateLabel = findViewById(R.id.state_label)
        stateHint = findViewById(R.id.state_hint)
        topState = findViewById(R.id.top_state)
        infoHeader = findViewById(R.id.info_header)
        infoContent = findViewById(R.id.info_content)
        infoHeader.setOnClickListener { toggleInfo() }
        next.setOnClickListener { sendToService(BypassService.ACTION_NEXT) }
        findViewById<Button>(R.id.diag_btn).setOnClickListener { startActivity(Intent(this, DiagActivity::class.java)) }
        button.setOnClickListener { onToggle() }
        updateBtn = findViewById(R.id.update_btn)
        updateBtn.setOnClickListener { onUpdate() }
        button.requestFocus()
    }

    override fun onStart() {
        super.onStart()
        Status.listener = { runOnUiThread { render() } }
        render()
    }

    override fun onStop() {
        Status.listener = null
        statePulse?.cancel()
        statePulse = null
        stateHint.alpha = 1f
        super.onStop()
    }

    private fun toggleInfo() {
        infoExpanded = !infoExpanded
        infoContent.visibility = if (infoExpanded) android.view.View.VISIBLE else android.view.View.GONE
        infoHeader.text = if (infoExpanded) "⌄   Информация" else "›   Информация"
    }

    private fun setRunningIndicator(running: Boolean) {
        if (running) {
            stateHint.setBackgroundResource(R.drawable.state_badge)
            stateHint.setTextColor(getColor(R.color.success))
            if (statePulse?.isRunning != true) {
                statePulse?.cancel()
                statePulse = ObjectAnimator.ofFloat(stateHint, "alpha", 0.62f, 1f).apply {
                    duration = 850L
                    repeatMode = ValueAnimator.REVERSE
                    repeatCount = ValueAnimator.INFINITE
                    start()
                }
            }
        } else {
            statePulse?.cancel()
            statePulse = null
            stateHint.alpha = 1f
            stateHint.setBackgroundResource(R.drawable.state_hint)
            stateHint.setTextColor(getColor(R.color.muted))
        }
    }

    private fun onToggle() {
        when (Status.state) {
            State.OFF, State.ERROR -> requestStart()
            State.STOPPING -> Unit
            else -> sendToService(BypassService.ACTION_STOP)
        }
    }

    private fun requestStart() {
        // Системный диалог подтверждения VPN (на ТВ управляется пультом)
        val consent = VpnService.prepare(this)
        if (consent != null) {
            try {
                startActivityForResult(consent, REQ_VPN)
            } catch (e: android.content.ActivityNotFoundException) {
                val m = "VPN Service: эта прошивка не показывает системное окно разрешения VPN, обход невозможен"
                Status.fail(m)
                Status.set(State.ERROR, m)
            }
        } else {
            launchService()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) launchService()
    }

    private fun launchService() {
        val i = Intent(this, BypassService::class.java).setAction(BypassService.ACTION_START)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i) else startService(i)
    }

    private fun sendToService(action: String) {
        startService(Intent(this, BypassService::class.java).setAction(action))
    }

    private lateinit var updateBtn: Button
    @Volatile private var updating = false

    /** «Обновить приложение»: проверяет последний релиз, скачивает APK и открывает системный установщик. */
    private fun onUpdate() {
        if (updating) return
        updating = true
        val idle = "Обновить приложение"
        updateBtn.isEnabled = false
        updateBtn.text = "Проверяю…"
        Thread {
            var msg: String? = null
            try {
                when (val c = Updater.check(this)) {
                    is Updater.Check.Failed -> msg = c.msg
                    is Updater.Check.UpToDate -> msg = "Установлена последняя версия"
                    is Updater.Check.Newer -> {
                        val apk = Updater.download(this, c.r) { pct ->
                            runOnUiThread { updateBtn.text = if (pct >= 0) "Скачиваю $pct%" else "Скачиваю…" }
                        }
                        runOnUiThread { updateBtn.text = "Устанавливаю…" }
                        msg = Updater.install(this, apk)
                    }
                }
            } catch (e: Exception) {
                msg = "Не удалось скачать обновление: ${e.message ?: e.javaClass.simpleName}"
            }
            runOnUiThread {
                updating = false
                updateBtn.isEnabled = true
                updateBtn.text = idle
                if (msg != null) android.widget.Toast.makeText(this, msg, android.widget.Toast.LENGTH_LONG).show()
            }
        }.start()
    }

    private fun versionName(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: ""
    } catch (e: Exception) {
        ""
    }

    /** Строки «компонент: состояние» и последняя ошибка для правой колонки. */
    private fun componentsText(): String {
        val sb = StringBuilder("\n\nNeVZapret ").append(versionName()).append("\n\nКомпоненты:")
        for (n in Status.COMP_NAMES) {
            val c = Status.components[n]
            val mark = when (c?.ok) {
                true -> "✓"
                false -> "✗"
                null -> "·"
            }
            sb.append("\n  ").append(mark).append(' ').append(n)
            if (c != null && c.note.isNotEmpty()) sb.append(": ").append(c.note)
        }
        if (Status.ipMode.isNotEmpty()) sb.append("\n\nРежим сети: ").append(Status.ipMode)
        if (Status.privateDns.isNotEmpty()) sb.append("\nЧастный DNS: ").append(Status.privateDns)
        if (Status.dnsInfo.isNotEmpty()) sb.append("\n").append(Status.dnsInfo)
        if (Status.tunInfo.isNotEmpty()) sb.append("\nDNS через туннель: ").append(Status.tunInfo)
        if (Status.blockInfo.isNotEmpty()) sb.append("\n\nБез обхода:\n").append(Status.blockInfo)
        if (Status.mtuInfo.isNotEmpty()) sb.append("\n\nMTU: ").append(Status.mtuInfo)
        if (Status.quicInfo.isNotEmpty()) sb.append("\n\nQUIC: ").append(Status.quicInfo)
        if (Status.udpInfo.isNotEmpty()) sb.append("\nUDP: ").append(Status.udpInfo)
        if (Status.hint.isNotEmpty()) sb.append("\n\n⚠ ").append(Status.hint)
        if (Status.lastError.isNotEmpty()) sb.append("\n\nПоследняя ошибка:\n").append(Status.lastError)
        return sb.toString()
    }

    private fun render() {
        val d = Status.detail
        next.isEnabled = Status.state == State.ON
        next.alpha = if (next.isEnabled) 1f else 0.4f
        when (Status.state) {
            State.OFF -> {
                setRunningIndicator(false)
                button.text = "⏻"
                stateLabel.text = "ВЫКЛЮЧЕНО"
                stateHint.text = "● Движок остановлен"
                topState.text = "● СИСТЕМА ГОТОВА"
                button.setBackgroundResource(R.drawable.power_button)
                status.text = (if (Status.lastError.isNotEmpty()) componentsText() else "Ожидание запуска") + (lastCrash?.let { "\n\nПрошлый сбой:\n$it" } ?: "")
            }
            State.STARTING, State.NETCHECK, State.SEARCHING, State.TUNNEL, State.YTCHECK, State.RECOVERING -> {
                setRunningIndicator(false)
                button.text = "⏻"
                stateLabel.text = Status.state.title.uppercase()
                stateHint.text = "● " + d.lines().firstOrNull().orEmpty().take(48)
                topState.text = "● " + Status.state.title.uppercase()
                button.setBackgroundResource(R.drawable.power_button)
                status.text = "$d" + componentsText()
            }
            State.ON -> {
                setRunningIndicator(true)
                button.text = "⏻"
                stateLabel.text = "ОСТАНОВИТЬ"
                stateHint.text = "● Движок запущен"
                topState.text = "● СИСТЕМА РАБОТАЕТ"
                button.setBackgroundResource(R.drawable.power_button)
                status.text = "$d" + componentsText()
            }
            State.STOPPING -> {
                setRunningIndicator(false)
                button.text = "⏻"
                stateLabel.text = "ОСТАНОВКА…"
                stateHint.text = "● Останавливаю движок"
                topState.text = "● ОСТАНОВКА"
                button.setBackgroundResource(R.drawable.power_button)
                status.text = ""
            }
            State.ERROR -> {
                setRunningIndicator(false)
                button.text = "⏻"
                stateLabel.text = "ОШИБКА"
                stateHint.text = "● Требуется проверка"
                topState.text = "● ЕСТЬ ОШИБКА"
                button.setBackgroundResource(R.drawable.power_button)
                status.text = "Ошибка: $d" + componentsText()
            }
        }
    }

    private companion object {
        const val REQ_VPN = 1
    }
}
