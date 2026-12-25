package hev.htproxy;

/**
 * JNI-обёртка над hev-socks5-tunnel (tun -> SOCKS5).
 * Пакет, имя класса и сигнатуры методов должны точно совпадать с тем,
 * что библиотека регистрирует в JNI_OnLoad, иначе загрузка падает с JNI_ERR.
 */
public class TProxyService {
    static {
        System.loadLibrary("hev-socks5-tunnel");
    }

    public static native boolean TProxyStartService(String configPath, int fd);

    public static native boolean TProxyStopService();

    public static native boolean TProxyIsRunning();

    public static native long[] TProxyGetStats();
}
