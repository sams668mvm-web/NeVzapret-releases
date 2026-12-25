package com.example.dpibypass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log

/**
 * После перезагрузки ТВ включает обход, если перед выключением он работал и разрешение VPN сохранилось.
 * Если пользователь сам выключил обход, после перезагрузки он остаётся выключенным.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = ctx.getSharedPreferences("bypass", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("was_on", false)) return
        if (VpnService.prepare(ctx) != null) return // разрешение VPN отозвано: нужен ручной запуск
        try {
            val i = Intent(ctx, BypassService::class.java).setAction(BypassService.ACTION_START)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        } catch (e: Exception) {
            Log.w("DpiBypass", "автозапуск не удался", e)
        }
    }
}
