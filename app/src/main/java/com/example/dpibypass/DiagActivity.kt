package com.example.dpibypass

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.ScrollView
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Раздел «Диагностика»: отчёт на экране, проверка по запросу и сохранение в TXT. Управляется пультом. */
class DiagActivity : Activity() {

    private lateinit var body: TextView
    private lateinit var scroll: ScrollView
    private lateinit var saved: TextView
    private lateinit var checkNow: Button
    private val handler = Handler(Looper.getMainLooper())
    private var lastText = ""

    private val ticker = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_diag)
        body = findViewById(R.id.report)
        scroll = findViewById(R.id.scroll)
        saved = findViewById(R.id.saved)
        checkNow = findViewById(R.id.check_now)
        findViewById<Button>(R.id.back).setOnClickListener { finish() }
        findViewById<Button>(R.id.save).setOnClickListener { saveReport() }
        checkNow.setOnClickListener { runChecks() }
        checkNow.requestFocus()
    }

    override fun onStart() {
        super.onStart()
        handler.post(ticker)
    }

    override fun onStop() {
        handler.removeCallbacks(ticker)
        super.onStop()
    }

    private fun refresh() {
        val t = try {
            Report.build(this)
        } catch (e: Throwable) {
            "Не удалось собрать отчёт: $e"
        }
        if (t != lastText) {
            lastText = t
            val y = scroll.scrollY
            body.text = t
            scroll.post { scroll.scrollTo(0, y) }
        }
    }

    /** Внеплановая проверка: ресурсы через обход (если он включён), DNS, IPv6 и QUIC напрямую. */
    private fun runChecks() {
        checkNow.isEnabled = false
        checkNow.text = "Проверяю…"
        BypassService.diagRequested = true
        Thread {
            val sb = StringBuilder()
            try {
                val d = Net.dnsCheck()
                sb.append(d.lines.joinToString("\n")).append('\n')
                sb.append("IPv6 напрямую: ").append(if (Net.v6Works()) "работает" else "недоступен").append('\n')
                sb.append("QUIC напрямую: ").append(Net.quicDirect().note).append('\n')
                sb.append("Интернет (TCP 443): ").append(if (Net.internetOk()) "есть" else "нет").append('\n')
            } catch (e: Throwable) {
                sb.append("ошибка проверки: ").append(e)
            }
            val stamp = SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(Date())
            Status.manualChecks = "($stamp)\n" + sb.toString().trim()
            runOnUiThread {
                checkNow.isEnabled = true
                checkNow.text = "Проверить сейчас"
                refresh()
            }
        }.start()
    }

    private fun saveReport() {
        Thread {
            val msg = try {
                "Отчёт сохранён: " + Report.save(this, Report.build(this))
            } catch (e: Throwable) {
                "Не удалось сохранить отчёт: ${e.message ?: e.javaClass.simpleName}"
            }
            runOnUiThread { saved.text = msg }
        }.start()
    }
}
