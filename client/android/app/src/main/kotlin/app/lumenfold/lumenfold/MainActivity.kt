package app.lumenfold.lumenfold

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private var pendingVpn: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        MethodChannel(messenger, "lumenfold/secure_store").setMethodCallHandler { call, result ->
            when (call.method) {
                "write" -> {
                    val payload = call.argument<String>("payload")
                    if (payload.isNullOrEmpty()) {
                        result.error("empty", "Nothing to store", null)
                    } else {
                        TokenStore.write(this, payload)
                        result.success(null)
                    }
                }
                "read" -> result.success(TokenStore.read(this))
                "clear" -> {
                    TokenStore.clear(this)
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
        MethodChannel(messenger, "lumenfold/tun").setMethodCallHandler { call, result ->
            when (call.method) {
                "prepare" -> prepareVpn(result)
                "start" -> {
                    val config = call.argument<String>("config")
                    if (config.isNullOrEmpty()) {
                        result.success(mapOf("ok" to false, "error" to "NO_CONFIG"))
                        return@setMethodCallHandler
                    }
                    XrayRuntime.offerConfig(config)
                    startService(Intent(this, LumenfoldVpnService::class.java))
                    result.success(mapOf("ok" to true))
                }
                "status" -> result.success(XrayRuntime.status())
                "stop" -> {
                    stopService(Intent(this, LumenfoldVpnService::class.java))
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun prepareVpn(result: MethodChannel.Result) {
        val intent = VpnService.prepare(this)
        if (intent == null) {
            result.success(true)
            return
        }
        pendingVpn = result
        @Suppress("DEPRECATION")
        startActivityForResult(intent, VPN_REQUEST)
    }

    @Deprecated("Activity result contract is unavailable on FlutterActivity")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == VPN_REQUEST) {
            pendingVpn?.success(resultCode == Activity.RESULT_OK)
            pendingVpn = null
            return
        }
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    companion object {
        private const val VPN_REQUEST = 7401
    }
}
