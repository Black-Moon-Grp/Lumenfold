package app.lumenfold.lumenfold

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

/**
 * Userspace tunnel. Traffic is handed to libXray when that library is on the
 * APK. Without it the service stops instead of black-holing the device.
 */
class LumenfoldVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val missing = XrayRuntime.availabilityError()
        if (missing != null) {
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification())
        tun?.close()
        tun = Builder()
            .setSession("Lumenfold")
            .addAddress("10.7.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
            .establish()
        if (tun == null) {
            halt()
            return START_NOT_STICKY
        }
        val error = XrayRuntime.start(filesDir.resolve("client-xray.json").absolutePath)
        if (error != null) {
            tun?.close()
            tun = null
            halt()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    @Suppress("DEPRECATION")
    private fun halt() {
        stopForeground(true)
        stopSelf()
    }

    override fun onDestroy() {
        XrayRuntime.stop()
        tun?.close()
        tun = null
        super.onDestroy()
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL, "Lumenfold", NotificationManager.IMPORTANCE_LOW)
            manager.createNotificationChannel(channel)
        }
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Lumenfold")
            .setContentText("Tunnel is up")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
    }

    companion object {
        private const val CHANNEL = "lumenfold"
        private const val NOTIFICATION_ID = 17
    }
}

object XrayRuntime {
    fun availabilityError(): String? {
        for (name in CLASSES) {
            try {
                Class.forName(name)
                return null
            } catch (_: ClassNotFoundException) {
                continue
            }
        }
        return "LIBXRAY_NOT_BUNDLED"
    }

    fun start(configPath: String): String? {
        for (name in CLASSES) {
            try {
                val clazz = Class.forName(name)
                val method = clazz.methods.firstOrNull { it.name == "runXray" && it.parameterTypes.isNotEmpty() }
                    ?: continue
                val args = Array<Any>(method.parameterTypes.size) { index ->
                    if (index == 0) configPath else ""
                }
                val value = method.invoke(null, *args)?.toString()
                if (!value.isNullOrEmpty()) return value
                return null
            } catch (_: ClassNotFoundException) {
                continue
            } catch (_: Exception) {
                return "LIBXRAY_START_FAILED"
            }
        }
        return "LIBXRAY_NOT_BUNDLED"
    }

    fun stop() {
        for (name in CLASSES) {
            try {
                val clazz = Class.forName(name)
                val method = clazz.methods.firstOrNull { it.name == "stopXray" && it.parameterTypes.isEmpty() } ?: continue
                method.invoke(null)
                return
            } catch (_: Exception) {
                continue
            }
        }
    }

    private val CLASSES = listOf("libXray.LibXray", "libv2ray.Libv2ray", "mobile.Mobile")
}
