package com.example.dpibypass

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Режим работы сети: что делать с IPv6 внутри туннеля. */
enum class IpMode(val title: String) {
    /** В сети нет IPv6: в туннель добавляется только IPv4-маршрут. */
    V4("IPv4"),

    /** IPv6 работает: в туннеле оба протокола, IPv6-адреса передаются в tpws. */
    DUAL("IPv4 + IPv6"),

    /** IPv6 есть, но не работает через обход: IPv6-маршрут остаётся в туннеле, а запросы по нему сразу отклоняются. */
    COMPAT("Совместимый")
}

/** Снимок сетевого подключения ТВ (без учёта нашего VPN). */
data class NetSnap(
    val transport: String,
    val v6Global: Boolean,
    val v6Route: Boolean,
    val dnsServers: List<String>,
    val privateDns: String,
    val privateStrict: Boolean,
    val mtu: Int,
    val validated: Boolean
)

data class DnsResult(val ok: Boolean, val poisoned: Boolean, val lines: List<String>)

/** Результат проверки: ok = null означает «проверить не удалось, это не сбой». */
data class Probe(val ok: Boolean?, val note: String)

object Net {

    /** Подключение, которое использует ТВ вне VPN: лучшее из доступных по приоритету. */
    @Suppress("DEPRECATION")
    fun snapshot(ctx: Context): NetSnap? {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        var best: Network? = null
        var bestScore = -1
        for (n in cm.allNetworks) {
            val c = cm.getNetworkCapabilities(n) ?: continue
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            var score = 1
            if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 4
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 2
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 1
            if (score > bestScore) {
                best = n
                bestScore = score
            }
        }
        val net = best ?: return null
        val caps = cm.getNetworkCapabilities(net) ?: return null
        val lp = cm.getLinkProperties(net) ?: return null

        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная сеть"
            else -> "другая"
        }
        val v6Global = lp.linkAddresses.any { la ->
            val a = la.address
            a is Inet6Address && !a.isLinkLocalAddress && !a.isLoopbackAddress &&
                !a.isSiteLocalAddress && (a.address[0].toInt() and 0xFE) != 0xFC
        }
        val v6Route = lp.routes.any { it.isDefaultRoute && it.gateway is Inet6Address }

        var pd = "нет данных (Android ниже 9)"
        var strict = false
        if (Build.VERSION.SDK_INT >= 28) {
            val name = lp.privateDnsServerName
            strict = name != null
            pd = when {
                name != null -> "строгий ($name)"
                lp.isPrivateDnsActive -> "автоматический"
                else -> "выключен"
            }
        }
        val mtu = if (Build.VERSION.SDK_INT >= 29) lp.mtu else 0
        return NetSnap(
            transport, v6Global, v6Route,
            lp.dnsServers.mapNotNull { it.hostAddress },
            pd, strict, mtu,
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        )
    }

    /**
     * Выбор режима по результатам диагностики. Просто выключить IPv6 нельзя: если он в сети есть,
     * маршрут остаётся в туннеле, иначе IPv6-трафик пошёл бы мимо VPN.
     */
    fun chooseMode(s: NetSnap?): Pair<IpMode, String> {
        if (s == null) return IpMode.COMPAT to "сеть не определена, безопасный режим"
        if (!s.v6Global || !s.v6Route) return IpMode.V4 to "в сети нет рабочего IPv6"
        return if (v6Works()) IpMode.DUAL to "IPv6 доступен"
        else IpMode.COMPAT to "IPv6 в сети есть, но не работает"
    }

    fun tcpOk(host: String, port: Int, ms: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(host, port), ms) }
        true
    } catch (e: Exception) {
        false
    }

    /** Доступен ли IPv6-интернет напрямую (наш процесс исключён из VPN, проверка идёт по реальной сети). */
    fun v6Works(): Boolean = tcpOk("2001:4860:4860::8888", 443, 2500)

    fun internetOk(): Boolean = tcpOk("1.1.1.1", 443, 2500) || tcpOk("8.8.8.8", 443, 2500)

    /** Работает ли IPv6 через цепочку фасад → tpws. */
    fun v6ViaFront(): Boolean = try {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", Strategies.PORT))
        Socket(proxy).use {
            it.connect(InetSocketAddress(InetAddress.getByName("2001:4860:4860::8888"), 443), 5000)
        }
        true
    } catch (e: Exception) {
        false
    }

    /**
     * Есть ли у провайдера проблема с QUIC. Отправляем пакет QUIC с неизвестной версией на UDP/443 серверов Google:
     * исправная сеть и сервер отвечают «Version Negotiation». Нет ответа значит UDP/443 фильтруется.
     * Проверка идёт напрямую (процесс приложения исключён из VPN).
     */
    fun quicDirect(): Probe {
        val ip = Dns.resolveA("www.youtube.com") ?: return Probe(null, "нет адреса для проверки QUIC")
        val pkt = ByteArray(1200)
        pkt[0] = 0xC3.toByte()
        pkt[1] = 0x1a
        pkt[2] = 0x2a
        pkt[3] = 0x3a
        pkt[4] = 0x4a
        pkt[5] = 8
        pkt[14] = 8
        val rnd = java.util.Random()
        for (i in 6..13) pkt[i] = rnd.nextInt(256).toByte()
        for (i in 15..22) pkt[i] = rnd.nextInt(256).toByte()
        val s = DatagramSocket()
        return try {
            s.soTimeout = 2500
            s.connect(InetAddress.getByAddress(ip), 443)
            val t0 = System.currentTimeMillis()
            s.send(DatagramPacket(pkt, pkt.size))
            s.receive(DatagramPacket(ByteArray(1500), 1500))
            Probe(true, "UDP/443 до серверов Google доходит (ответ за ${System.currentTimeMillis() - t0} мс)")
        } catch (e: SocketTimeoutException) {
            Probe(false, "нет ответа на QUIC-пакет: UDP/443 блокируется или фильтруется")
        } catch (e: Exception) {
            Probe(null, "проверка QUIC не удалась: ${e.javaClass.simpleName}")
        } finally {
            s.close()
        }
    }

    /**
     * Самопроверка UDP-ретрансляции фасада: пакет на UDP/443 (должен быть отброшен) и DNS-запрос по UDP
     * к 8.8.8.8:53 через SOCKS5 UDP ASSOCIATE (должен получить ответ).
     */
    fun udpViaFront(): Probe {
        return try {
            Socket("127.0.0.1", Strategies.PORT).use { tcp ->
                tcp.soTimeout = 3000
                val o = tcp.getOutputStream()
                val i = tcp.getInputStream()
                o.write(byteArrayOf(5, 1, 0))
                o.flush()
                if (i.read() != 5 || i.read() != 0) return Probe(false, "SOCKS5-рукопожатие не прошло")
                o.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
                o.flush()
                val hdr = ByteArray(10)
                var n = 0
                while (n < 10) {
                    val r = i.read(hdr, n, 10 - n)
                    if (r < 0) return Probe(false, "фасад закрыл соединение")
                    n += r
                }
                if (hdr[1].toInt() != 0) return Probe(false, "фасад отклонил UDP ASSOCIATE (код ${hdr[1]})")
                val port = ((hdr[8].toInt() and 0xFF) shl 8) or (hdr[9].toInt() and 0xFF)
                val s = DatagramSocket()
                try {
                    s.soTimeout = 2500
                    val relay = InetSocketAddress("127.0.0.1", port)
                    fun wrap(ip: IntArray, dport: Int, data: ByteArray): DatagramPacket {
                        val b = ByteArray(10 + data.size)
                        b[3] = 1
                        for (k in 0 until 4) b[4 + k] = ip[k].toByte()
                        b[8] = (dport shr 8).toByte()
                        b[9] = (dport and 0xFF).toByte()
                        System.arraycopy(data, 0, b, 10, data.size)
                        return DatagramPacket(b, b.size, relay)
                    }
                    // 1) QUIC-подобный пакет: ответа быть не должно, фасад считает его отброшенным
                    s.send(wrap(intArrayOf(8, 8, 8, 8), 443, ByteArray(64)))
                    // 2) DNS-запрос www.youtube.com (A) к 8.8.8.8
                    val q = java.io.ByteArrayOutputStream()
                    q.write(byteArrayOf(0x5A, 0x5A, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                    for (label in "www.youtube.com".split('.')) {
                        q.write(label.length)
                        q.write(label.toByteArray())
                    }
                    q.write(byteArrayOf(0, 0, 1, 0, 1))
                    val t0 = System.currentTimeMillis()
                    s.send(wrap(intArrayOf(8, 8, 8, 8), 53, q.toByteArray()))
                    val rp = DatagramPacket(ByteArray(1500), 1500)
                    s.receive(rp)
                    val d = rp.data
                    val ok = rp.length > 12 && d[10].toInt() == 0x5A && d[11].toInt() == 0x5A
                    Probe(ok, if (ok) "UDP-ретрансляция работает (DNS по UDP за ${System.currentTimeMillis() - t0} мс)"
                    else "ответ UDP не похож на DNS")
                } finally {
                    s.close()
                }
            }
        } catch (e: SocketTimeoutException) {
            Probe(false, "UDP-ретрансляция не ответила за 2,5 с (сеть может блокировать UDP/53 до 8.8.8.8)")
        } catch (e: Exception) {
            Probe(false, "самопроверка UDP не удалась: ${e.javaClass.simpleName}")
        }
    }

    class BlockResult(val lines: List<String>, val ipBlock: Boolean)

    /**
     * Определяет, как именно провайдер блокирует YouTube, без участия обхода (процесс приложения исключён из VPN).
     * TCP не устанавливается: блокировка по IP, tpws не поможет. TCP есть, а TLS зависает или сбрасывается:
     * блокировка по SNI (DPI), её tpws и обходит. Всё проходит: блокировки на этом ресурсе нет.
     * www.google.com служит контролем: если не открывается и он, проблема не в YouTube, а в сети.
     */
    fun blockCheck(): BlockResult {
        val hosts = listOf("www.google.com", "www.youtube.com", "redirector.googlevideo.com", "youtubei.googleapis.com")
        val out = arrayOfNulls<Pair<String, String>>(hosts.size)
        val ts = hosts.mapIndexed { i, h ->
            Thread { out[i] = blockProbe(h) }.also {
                it.isDaemon = true
                it.start()
            }
        }
        for (t in ts) t.join(14000)
        val lines = hosts.mapIndexed { i, h ->
            (if (i == 0) "контроль " else "") + "$h: " + (out[i]?.second ?: "нет ответа")
        }
        val controlOk = out[0]?.first == "ok"
        val ipBlock = controlOk && (1 until hosts.size).all { out[it]?.first == "tcp-timeout" }
        return BlockResult(lines, ipBlock)
    }

    private fun blockProbe(host: String): Pair<String, String> {
        val ip = Dns.resolveA(host) ?: try {
            InetAddress.getAllByName(host).filterIsInstance<Inet4Address>().firstOrNull()?.address
        } catch (e: Exception) {
            null
        } ?: return "dns" to "имя не разрешилось"
        val addr = InetAddress.getByAddress(host, ip)
        val raw = Socket()
        try {
            val t0 = System.currentTimeMillis()
            try {
                raw.connect(InetSocketAddress(addr, 443), 5000)
            } catch (e: SocketTimeoutException) {
                return "tcp-timeout" to "TCP до ${addr.hostAddress}:443 не устанавливается (таймаут): блокировка по IP"
            } catch (e: Exception) {
                return "tcp-fail" to "TCP до ${addr.hostAddress}:443: ${e.javaClass.simpleName}"
            }
            raw.soTimeout = 5000
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, host, 443, true) as SSLSocket
            return try {
                ssl.startHandshake()
                "ok" to "TCP и TLS проходят напрямую (${System.currentTimeMillis() - t0} мс)"
            } catch (e: SocketTimeoutException) {
                "tls-timeout" to "TCP есть, TLS зависает: блокировка по SNI (DPI)"
            } catch (e: java.io.IOException) {
                val m = (e.message ?: "")
                if (m.contains("certificate", true) || m.contains("Trust anchor", true)) {
                    "tls-cert" to "подмена сертификата (прозрачный прокси провайдера)"
                } else {
                    "tls-reset" to "TLS сброшен (${e.javaClass.simpleName}): блокировка по SNI (DPI)"
                }
            }
        } finally {
            try {
                raw.close()
            } catch (e: Exception) {
                // уже закрыт
            }
        }
    }

    private fun isBogon(b: ByteArray): Boolean {
        if (b.size != 4) return false
        val a = b[0].toInt() and 0xFF
        val c = b[1].toInt() and 0xFF
        return a == 0 || a == 127 || a == 10 || a >= 224 ||
            (a == 172 && (c and 0xF0) == 16) ||
            (a == 192 && c == 168) ||
            (a == 169 && c == 254) ||
            (a == 198 && (c and 0xFE) == 18) ||
            (a == 100 && (c and 0xC0) == 64)
    }

    private fun <T> timed(ms: Long, f: () -> T): T? {
        var res: T? = null
        val t = Thread {
            try {
                res = f()
            } catch (e: Exception) {
                // имя не разрешилось
            }
        }
        t.isDaemon = true
        t.start()
        t.join(ms)
        return res
    }

    private fun fmt(b: ByteArray) = b.joinToString(".") { (it.toInt() and 0xFF).toString() }

    /**
     * Проверка DNS: системный резолвер и публичные серверы, записи A и AAAA.
     * Подмена определяется по «служебным» адресам в ответе (127.x, 10.x, 192.168.x и т.п.).
     */
    fun dnsCheck(): DnsResult {
        val host = "www.youtube.com"
        val lines = ArrayList<String>()

        val t0 = System.currentTimeMillis()
        val sys = timed(5000) { InetAddress.getAllByName(host).toList() }
        val ms = System.currentTimeMillis() - t0
        val sys4 = sys.orEmpty().filterIsInstance<Inet4Address>()
        val sys6 = sys.orEmpty().filterIsInstance<Inet6Address>()
        lines += if (sys == null) "системный DNS: нет ответа за 5 с"
        else "системный DNS: A=${sys4.size}, AAAA=${sys6.size} ($ms мс)" +
            (sys4.firstOrNull()?.hostAddress?.let { ", $it" } ?: "")

        val p4 = Dns.resolveA(host)
        val p6 = Dns.resolveAAAA(host)
        lines += "публичный DNS: A=" + (p4?.let { fmt(it) } ?: "нет") + ", AAAA=" + (if (p6 != null) "есть" else "нет")

        val bogonSys = sys4.any { isBogon(it.address) }
        val bogonPub = p4 != null && isBogon(p4)
        if (bogonSys) lines += "системный DNS вернул служебный адрес (${sys4.first { isBogon(it.address) }.hostAddress}): вероятна подмена"
        if (bogonPub) lines += "публичный DNS вернул служебный адрес (${fmt(p4!!)}): провайдер перехватывает DNS"

        val ok = (sys4.isNotEmpty() && !bogonSys) || (p4 != null && !bogonPub)
        if (!ok) lines += "имя $host не разрешилось ни одним способом"
        return DnsResult(ok, bogonSys || bogonPub, lines)
    }

    /**
     * Проверка «изнутри» туннеля: DNS через mapdns и HTTPS по сети VPN. Приложение исключено из VPN,
     * поэтому система может не дать ему эту сеть: тогда результат null («не удалось проверить»).
     * false ставится только если до туннеля достучаться удалось, а ответ неверный.
     */
    @Suppress("DEPRECATION")
    fun tunProbe(ctx: Context): Probe {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val vpn = try {
            cm.allNetworks.firstOrNull { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        } catch (e: Exception) {
            null
        } ?: return Probe(null, "сеть VPN не найдена")

        val addrs = try {
            vpn.getAllByName("www.youtube.com")
        } catch (e: Exception) {
            return Probe(null, "недоступно для самого приложения (оно исключено из VPN)")
        }
        val a = addrs.firstOrNull { it is Inet4Address } ?: return Probe(null, "mapdns не вернул IPv4-адрес, проверка недоступна")
        val b = a.address
        val mapped = (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xC0) == 64
        // Приложение исключено из VPN, поэтому система может разрешать имя в обход туннеля, и реальный адрес в ответе
        // не доказывает неисправность. Такой результат считается «проверить не удалось», а не сбоем.
        if (!mapped) return Probe(null, "изнутри туннеля проверить нельзя: приложение исключено из VPN (ответ ${a.hostAddress})")
        return try {
            val t0 = System.currentTimeMillis()
            val c = vpn.openConnection(URL("https://www.youtube.com/generate_204")) as HttpURLConnection
            c.connectTimeout = 6000
            c.readTimeout = 6000
            c.instanceFollowRedirects = false
            val code = c.responseCode
            c.disconnect()
            Probe(code > 0, "mapdns работает, HTTPS через tun: $code за ${System.currentTimeMillis() - t0} мс")
        } catch (e: Exception) {
            Probe(false, "mapdns работает, но HTTPS через tun не прошёл: ${e.javaClass.simpleName}")
        }
    }
}
