package com.example.dpibypass

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Random

/**
 * Собственный DNS-запрос напрямую к публичным серверам, мимо DNS провайдера.
 * Провайдерский DNS может отдавать адреса, до которых не добраться, или подменять ответы.
 */
object Dns {
    private val servers = listOf("8.8.8.8", "1.1.1.1", "9.9.9.9")
    private val rnd = Random()

    @Volatile
    private var downUntil = 0L

    /** Сбросить признак «публичные DNS недоступны» (например, после смены сети). */
    fun flush() {
        downUntil = 0L
    }

    /** IPv4-адрес (4 байта) или null, если имени нет или публичные DNS недоступны. */
    fun resolveA(name: String): ByteArray? = resolve(name, 1)

    /** IPv6-адрес (16 байт) или null. */
    fun resolveAAAA(name: String): ByteArray? = resolve(name, 28)

    private fun resolve(name: String, type: Int): ByteArray? {
        val now = System.currentTimeMillis()
        if (now < downUntil) return null
        var answered = false
        for (s in servers) {
            try {
                val r = query(s, name, type)
                answered = true
                if (r != null) return r
            } catch (e: IOException) {
                // таймаут или сеть: пробуем следующий сервер
            }
        }
        // ни один публичный DNS не ответил (например, UDP 53 закрыт): минуту не тратим время на них
        if (!answered) downUntil = now + 60_000
        return null
    }

    private fun query(server: String, name: String, type: Int): ByteArray? {
        val id = rnd.nextInt(0x10000)
        val q = ByteArrayOutputStream()
        q.write(id shr 8)
        q.write(id and 0xFF)
        q.write(0x01)
        q.write(0x00)
        q.write(0)
        q.write(1)
        for (i in 0 until 6) q.write(0)
        for (label in name.split('.')) {
            if (label.isEmpty()) continue
            val b = label.toByteArray(Charsets.ISO_8859_1)
            if (b.size > 63) return null
            q.write(b.size)
            q.write(b)
        }
        q.write(0)
        q.write(0)
        q.write(type)
        q.write(0)
        q.write(1)
        val data = q.toByteArray()

        val sock = DatagramSocket()
        try {
            sock.soTimeout = 1500
            sock.connect(InetAddress.getByName(server), 53)
            sock.send(DatagramPacket(data, data.size))
            val buf = ByteArray(1500)
            val p = DatagramPacket(buf, buf.size)
            sock.receive(p)
            return parse(buf, p.length, id, type)
        } finally {
            sock.close()
        }
    }

    private fun u16(b: ByteArray, pos: Int): Int =
        ((b[pos].toInt() and 0xFF) shl 8) or (b[pos + 1].toInt() and 0xFF)

    private fun parse(b: ByteArray, len: Int, id: Int, qtype: Int): ByteArray? {
        if (len < 12) return null
        if (u16(b, 0) != id) return null
        if ((b[3].toInt() and 0x0F) != 0) return null
        val qd = u16(b, 4)
        val an = u16(b, 6)
        var pos = 12
        for (i in 0 until qd) {
            pos = skipName(b, pos, len) + 4
        }
        for (i in 0 until an) {
            if (pos >= len) return null
            pos = skipName(b, pos, len)
            if (pos + 10 > len) return null
            val type = u16(b, pos)
            val rdlen = u16(b, pos + 8)
            pos += 10
            if (pos + rdlen > len) return null
            if (type == qtype && rdlen == (if (qtype == 1) 4 else 16)) return b.copyOfRange(pos, pos + rdlen)
            pos += rdlen
        }
        return null
    }

    private fun skipName(b: ByteArray, start: Int, len: Int): Int {
        var pos = start
        while (pos < len) {
            val l = b[pos].toInt() and 0xFF
            if (l == 0) return pos + 1
            if ((l and 0xC0) == 0xC0) return pos + 2
            pos += 1 + l
        }
        return len
    }
}
