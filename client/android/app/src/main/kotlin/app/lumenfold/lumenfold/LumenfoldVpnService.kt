package app.lumenfold.lumenfold

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import go.Seq
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

/**
 * Device-wide tunnel. The TUN descriptor is handed to the in-process Xray core
 * (AndroidLibXrayLite), whose `tun` inbound reads it directly. This app is
 * excluded from the VPN, so the core's own sockets to the relay (and the
 * relay API calls) leave on the physical network and cannot loop back.
 */
class LumenfoldVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val config = XrayRuntime.takePendingConfig()
        if (config == null) {
            // Restarted by the system without a config in memory: do not leave a dead VPN up.
            halt()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification())
        XrayRuntime.stop()
        tun?.close()
        tun = null
        val builder = Builder()
            .setSession("Lumenfold")
            .setMtu(MTU)
            .addAddress("10.7.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:7::2", 128)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            XrayRuntime.fail("VPN_SELF_EXCLUDE_FAILED")
            halt()
            return START_NOT_STICKY
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        tun = builder.establish()
        val descriptor = tun
        if (descriptor == null) {
            XrayRuntime.fail("VPN_NOT_PREPARED")
            halt()
            return START_NOT_STICKY
        }
        val error = XrayRuntime.start(applicationContext, config, descriptor.fd)
        if (error != null) {
            tun?.close()
            tun = null
            halt()
            return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        // The user switched the VPN off in system settings or another VPN took over.
        XrayRuntime.stop()
        tun?.close()
        tun = null
        halt()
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
        private const val MTU = 1500
    }
}

/**
 * Thin wrapper over AndroidLibXrayLite (`libv2ray.aar`). The relay-only config
 * is held in memory just long enough to start the core; it is never written
 * to disk or logged. Errors are reported as fixed codes, not core messages,
 * because core messages can echo config values.
 */
object XrayRuntime {
    @Volatile private var pendingConfig: String? = null
    @Volatile private var lastError: String? = null
    private var controller: CoreController? = null
    private var envReady = false

    fun offerConfig(config: String) {
        lastError = null
        pendingConfig = config
    }

    fun takePendingConfig(): String? {
        val config = pendingConfig
        pendingConfig = null
        return config
    }

    fun fail(code: String) {
        lastError = code
    }

    @Synchronized
    fun start(context: Context, config: String, tunFd: Int): String? {
        try {
            if (!envReady) {
                Seq.setContext(context)
                // geoip.dat / geosite.dat are read from the AAR's APK assets when not on disk.
                Libv2ray.initCoreEnv(context.filesDir.absolutePath, "")
                envReady = true
            }
            val core = controller ?: Libv2ray.newCoreController(Callbacks).also { controller = it }
            core.startLoop(config, tunFd)
            if (!core.isRunning) {
                lastError = "XRAY_START_FAILED"
                return lastError
            }
            lastError = null
            return null
        } catch (error: Exception) {
            val message = error.message.orEmpty()
            lastError = if (message.startsWith("config error")) "XRAY_CONFIG_REJECTED" else "XRAY_START_FAILED"
            return lastError
        } catch (_: UnsatisfiedLinkError) {
            lastError = "LIBXRAY_NOT_BUNDLED"
            return lastError
        }
    }

    @Synchronized
    fun stop() {
        try {
            controller?.stopLoop()
        } catch (_: Exception) {
        }
    }

    @Synchronized
    fun status(): Map<String, Any?> = mapOf(
        "running" to (controller?.isRunning == true),
        "error" to lastError,
    )

    private object Callbacks : CoreCallbackHandler {
        override fun startup(): Long = 0
        override fun shutdown(): Long = 0
        override fun onEmitStatus(p0: Long, p1: String?): Long = 0
    }
}
