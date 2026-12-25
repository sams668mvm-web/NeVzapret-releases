package com.example.dpibypass

/** Один набор параметров tpws. Приложение перебирает их по порядку и оставляет рабочий. */
data class Strategy(val args: List<String>) {
    val title: String
        get() = if (args.isEmpty()) "без обхода" else args.joinToString(" ")
}

object Strategies {
    /** Локальный SOCKS5-порт фасада: к нему подключаются туннель и проверка. */
    const val PORT = 1080

    /** Порт, на котором слушает сам tpws (за фасадом). */
    const val TPWS_PORT = 1081

    /**
     * Список можно свободно менять. Если какой-то флаг не поддерживается вашей версией tpws,
     * процесс сразу завершится, и приложение просто перейдёт к следующему варианту.
     * Актуальный список флагов: tpws --help (или docs в репозитории zapret).
     */
    val ALL: List<Strategy> = listOf(
        Strategy(listOf("--split-pos=1,midsld", "--disorder")),
        Strategy(listOf("--split-pos=1,midsld")),
        Strategy(listOf("--split-pos=2", "--disorder")),
        Strategy(listOf("--split-pos=2")),
        Strategy(listOf("--tlsrec=midsld", "--split-pos=1")),
        Strategy(listOf("--tlsrec=midsld")),
        Strategy(listOf("--split-pos=1,midsld", "--oob")),
        Strategy(listOf("--split-pos=2", "--oob")),
        Strategy(listOf("--split-pos=host+3,midsld", "--disorder")),
        Strategy(listOf("--split-pos=host+3,midsld")),
        Strategy(listOf("--tlsrec=host+3", "--split-pos=host+3")),
        Strategy(listOf("--split-pos=1,host+3,midsld")),
        Strategy(listOf("--tlsrec=sniext+1", "--split-pos=1")),
        Strategy(listOf("--tlsrec=midsld", "--split-pos=midsld")),
        Strategy(listOf("--split-pos=1,sniext+1")),
        Strategy(listOf("--split-pos=sniext+1", "--disorder")),
        Strategy(listOf("--mss=88")),
        Strategy(emptyList())
    )
}
