package io.nexuswan.mobile.vpn

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.BaseActivityEventListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import com.facebook.react.modules.core.DeviceEventManagerModule
import io.nexuswan.mobile.BuildConfig
import io.nexuswan.mobile.ui.SafeInsetsDp
import io.nexuswan.mobile.ui.WindowInsetsTracker
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.regex.Pattern

class NexusWanVpnModule(private val reactCtx: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactCtx) {

    private val vault by lazy { KeystoreVault(reactCtx) }
    private val ioPool = Executors.newCachedThreadPool()
    private var pendingVpnPreparePromise: Promise? = null

    private val stateListener: (VpnRuntimeSnapshot) -> Unit = { snap ->
        emitEvent("NexusWanVpnStateChanged", snapshotToWritableMap(snap))
    }

    private val insetsListener: (SafeInsetsDp) -> Unit = { insets ->
        emitEvent("NexusWanInsetsChanged", insetsToWritableMap(insets))
    }

    private val activityListener = object : BaseActivityEventListener() {
        override fun onActivityResult(
            activity: Activity,
            requestCode: Int,
            resultCode: Int,
            data: Intent?,
        ) {
            if (requestCode == VPN_PREPARE_REQUEST_CODE) {
                val promise = pendingVpnPreparePromise
                pendingVpnPreparePromise = null
                if (resultCode == Activity.RESULT_OK) {
                    promise?.resolve(true)
                } else {
                    promise?.reject("VPN_PERMISSION_DENIED", "未授予系统 VPN 连接权限")
                }
            }
        }
    }

    init {
        reactCtx.addActivityEventListener(activityListener)
        NexusWanVpnService.addStateListener(stateListener)
        WindowInsetsTracker.addListener(insetsListener)
    }

    override fun invalidate() {
        WindowInsetsTracker.removeListener(insetsListener)
        NexusWanVpnService.removeStateListener(stateListener)
        reactCtx.removeActivityEventListener(activityListener)
        super.invalidate()
    }

    override fun getName(): String = "NexusWanVpn"

    @ReactMethod
    fun addListener(eventName: String?) {
        // Required for React Native NativeEventEmitter compatibility
    }

    @ReactMethod
    fun removeListeners(count: Int) {
        // Required for React Native NativeEventEmitter compatibility
    }

    @ReactMethod(isBlockingSynchronousMethod = true)
    fun getWindowInsetsSync(): WritableMap =
        insetsToWritableMap(WindowInsetsTracker.current(reactCtx))

    @ReactMethod
    fun getWindowInsets(promise: Promise) {
        promise.resolve(insetsToWritableMap(WindowInsetsTracker.current(reactCtx)))
    }

    @ReactMethod
    fun setSystemBarsAppearance(isDarkTheme: Boolean) {
        reactCtx.runOnUiQueueThread {
            val activity = reactCtx.currentActivity ?: return@runOnUiQueueThread
            try {
                WindowCompat.getInsetsController(activity.window, activity.window.decorView).apply {
                    isAppearanceLightStatusBars = !isDarkTheme
                    isAppearanceLightNavigationBars = !isDarkTheme
                }
            } catch (_: Throwable) {
            }
        }
    }

    @ReactMethod
    fun getHostInfo(promise: Promise) {
        try {
            val customName = runCatching {
                Settings.Global.getString(reactCtx.contentResolver, Settings.Global.DEVICE_NAME)
            }.getOrNull()
            val fallbackModel = listOfNotNull(
                Build.MANUFACTURER?.trim()?.takeIf { it.isNotEmpty() },
                Build.MODEL?.trim()?.takeIf { it.isNotEmpty() },
            ).joinToString("-")
            val deviceName = customName?.trim()?.takeIf { it.isNotEmpty() }
                ?: fallbackModel.ifEmpty { "Android-Device" }

            val pkgInfo = reactCtx.packageManager.getPackageInfo(reactCtx.packageName, 0)
            val map = Arguments.createMap().apply {
                putString("device_name", deviceName)
                putString("device_os", "android")
                putString("app_version", pkgInfo.versionName ?: BuildConfig.VERSION_NAME)
            }
            promise.resolve(map)
        } catch (e: Throwable) {
            promise.reject("HOST_INFO_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun getVpnStatus(promise: Promise) {
        promise.resolve(snapshotToWritableMap(NexusWanVpnService.runtimeSnapshot))
    }

    @ReactMethod
    fun prepareVpn(promise: Promise) {
        try {
            val activity = reactCtx.currentActivity
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && activity != null) {
                val granted = ContextCompat.checkSelfPermission(
                    reactCtx,
                    Manifest.permission.POST_NOTIFICATIONS,
                ) == PackageManager.PERMISSION_GRANTED
                if (!granted) {
                    ActivityCompat.requestPermissions(
                        activity,
                        arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                        NOTIF_PERMISSION_REQUEST_CODE,
                    )
                }
            }

            val prepareIntent = VpnService.prepare(reactCtx)
            if (prepareIntent == null) {
                promise.resolve(true)
                return
            }

            if (activity == null) {
                promise.reject("NO_ACTIVITY", "当前界面未处于前台，无法弹出 VPN 授权窗口")
                return
            }

            pendingVpnPreparePromise?.reject("CANCELLED", "已被新的授权请求取代")
            pendingVpnPreparePromise = promise
            activity.startActivityForResult(prepareIntent, VPN_PREPARE_REQUEST_CODE)
        } catch (e: Throwable) {
            promise.reject("VPN_PREPARE_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun ensureKeypair(profileId: String, promise: Promise) {
        ioPool.execute {
            try {
                val pubKey = vault.ensureKeypair(profileId)
                promise.resolve(pubKey)
            } catch (e: Throwable) {
                promise.reject("KEYSTORE_ERROR", e.message ?: "生成本地密钥失败", e)
            }
        }
    }

    @ReactMethod
    fun deleteKeypair(profileId: String, promise: Promise) {
        ioPool.execute {
            try {
                vault.deleteKeypair(profileId)
                promise.resolve(true)
            } catch (e: Throwable) {
                promise.reject("KEYSTORE_ERROR", e.message, e)
            }
        }
    }

    @ReactMethod
    fun connectTunnel(profileId: String, specJson: String, promise: Promise) {
        ioPool.execute {
            try {
                if (VpnService.prepare(reactCtx) != null) {
                    promise.reject("VPN_NOT_PREPARED", "请先授予系统 VPN 连接权限")
                    return@execute
                }

                val attemptId = NexusWanVpnService.prepareConnectAttempt()
                val intent = Intent(reactCtx, NexusWanVpnService::class.java).apply {
                    action = NexusWanVpnService.ACTION_CONNECT
                    putExtra(NexusWanVpnService.EXTRA_PROFILE_ID, profileId)
                    putExtra(NexusWanVpnService.EXTRA_SPEC_JSON, specJson)
                    putExtra(NexusWanVpnService.EXTRA_ATTEMPT_ID, attemptId)
                }
                ContextCompat.startForegroundService(reactCtx, intent)

                // Wait up to 4.5s for foreground VpnService to establish TUN & BoringTun session
                val deadline = System.currentTimeMillis() + 4500L
                while (System.currentTimeMillis() < deadline) {
                    val snap = NexusWanVpnService.runtimeSnapshot
                    if (snap.attemptId >= attemptId) {
                        if (snap.connected && snap.activeProfileId == profileId) {
                            promise.resolve(snapshotToWritableMap(snap))
                            return@execute
                        }
                        if (!snap.lastError.isNullOrBlank()) {
                            promise.reject("TUNNEL_CONNECT_FAILED", snap.lastError)
                            return@execute
                        }
                    }
                    Thread.sleep(80)
                }

                val finalSnap = NexusWanVpnService.runtimeSnapshot
                if (finalSnap.attemptId >= attemptId && !finalSnap.lastError.isNullOrBlank()) {
                    promise.reject("TUNNEL_CONNECT_FAILED", finalSnap.lastError)
                } else {
                    promise.resolve(snapshotToWritableMap(finalSnap))
                }
            } catch (e: Throwable) {
                promise.reject("TUNNEL_CONNECT_FAILED", e.message ?: "启动 VPN 服务失败", e)
            }
        }
    }

    @ReactMethod
    fun hotReloadTunnel(profileId: String, specJson: String, promise: Promise) {
        ioPool.execute {
            try {
                val snap = NexusWanVpnService.runtimeSnapshot
                if (!snap.connected || snap.activeProfileId != profileId) {
                    promise.resolve(snapshotToWritableMap(snap))
                    return@execute
                }

                val intent = Intent(reactCtx, NexusWanVpnService::class.java).apply {
                    action = NexusWanVpnService.ACTION_HOT_RELOAD
                    putExtra(NexusWanVpnService.EXTRA_PROFILE_ID, profileId)
                    putExtra(NexusWanVpnService.EXTRA_SPEC_JSON, specJson)
                }
                reactCtx.startService(intent)
                Thread.sleep(120)
                promise.resolve(snapshotToWritableMap(NexusWanVpnService.runtimeSnapshot))
            } catch (e: Throwable) {
                promise.reject("HOT_RELOAD_FAILED", e.message, e)
            }
        }
    }

    @ReactMethod
    fun disconnectTunnel(promise: Promise) {
        ioPool.execute {
            try {
                val intent = Intent(reactCtx, NexusWanVpnService::class.java).apply {
                    action = NexusWanVpnService.ACTION_DISCONNECT
                }
                reactCtx.startService(intent)

                val deadline = System.currentTimeMillis() + 2000L
                while (System.currentTimeMillis() < deadline) {
                    if (!NexusWanVpnService.runtimeSnapshot.connected) break
                    Thread.sleep(60)
                }
                promise.resolve(snapshotToWritableMap(NexusWanVpnService.runtimeSnapshot))
            } catch (e: Throwable) {
                promise.reject("DISCONNECT_FAILED", e.message, e)
            }
        }
    }

    @ReactMethod
    fun getLiveMetrics(promise: Promise) {
        try {
            val json = NexusWanVpnService.readLiveMetricsJson()
            val map = Arguments.createMap().apply {
                putBoolean("connected", json.optBoolean("connected", false))
                if (json.has("profile_id") && !json.isNull("profile_id")) {
                    putString("profile_id", json.optString("profile_id"))
                } else {
                    putNull("profile_id")
                }
                if (json.has("interface_name") && !json.isNull("interface_name")) {
                    putString("interface_name", json.optString("interface_name"))
                } else {
                    putNull("interface_name")
                }
                if (json.has("assigned_ip") && !json.isNull("assigned_ip")) {
                    putString("assigned_ip", json.optString("assigned_ip"))
                } else {
                    putNull("assigned_ip")
                }
                if (json.has("driver_type") && !json.isNull("driver_type")) {
                    putString("driver_type", json.optString("driver_type"))
                }
                putDouble("uptime_sec", json.optLong("uptime_sec", 0L).toDouble())
                putDouble("rx_bytes", json.optLong("rx_bytes", 0L).toDouble())
                putDouble("tx_bytes", json.optLong("tx_bytes", 0L).toDouble())
                putDouble("rx_bps", json.optLong("rx_bps", 0L).toDouble())
                putDouble("tx_bps", json.optLong("tx_bps", 0L).toDouble())
                if (json.has("last_handshake_ago_sec") && !json.isNull("last_handshake_ago_sec")) {
                    putDouble("last_handshake_ago_sec", json.optLong("last_handshake_ago_sec").toDouble())
                } else {
                    putNull("last_handshake_ago_sec")
                }
                if (json.has("handshake_rtt_ms") && !json.isNull("handshake_rtt_ms")) {
                    putInt("handshake_rtt_ms", json.optInt("handshake_rtt_ms"))
                } else {
                    putNull("handshake_rtt_ms")
                }
                putDouble("packet_loss_pct", json.optDouble("packet_loss_pct", 0.0))
                if (json.has("disco_public_key") && !json.isNull("disco_public_key")) {
                    putString("disco_public_key", json.optString("disco_public_key"))
                } else {
                    putNull("disco_public_key")
                }
                val epArr = Arguments.createArray()
                val rawEps = json.optJSONArray("discovered_endpoints")
                if (rawEps != null) {
                    for (i in 0 until rawEps.length()) {
                        val ep = rawEps.optString(i)
                        if (ep.isNotBlank()) epArr.pushString(ep)
                    }
                }
                putArray("discovered_endpoints", epArr)
                putBoolean("derp_connected", json.optBoolean("derp_connected", false))
                putInt("p2p_direct_peers", json.optInt("p2p_direct_peers", 0))
            }
            promise.resolve(map)
        } catch (e: Throwable) {
            promise.reject("METRICS_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun pingLanPeer(address: String, promise: Promise) {
        ioPool.execute {
            val cleanIp = address.trim()
            if (!IPV4_LITERAL_REGEX.matcher(cleanIp).matches()) {
                promise.reject("INVALID_IP", "仅支持探测有效的 IPv4 专网地址")
                return@execute
            }

            var reachable = false
            var latencyMs: Double? = null

            // 1) Up to 3 fast adaptive ICMP echo probes across the active VPN tun interface.
            // Returns immediately on first success while surviving cold WG handshakes or single L2 drops.
            for (attempt in 0 until 3) {
                try {
                    val startNs = System.nanoTime()
                    val proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", cleanIp)
                        .redirectErrorStream(true)
                        .start()
                    val exited = proc.waitFor(1200, TimeUnit.MILLISECONDS)
                    if (exited && proc.exitValue() == 0) {
                        val output = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                        reachable = true
                        val matcher = PING_TIME_REGEX.matcher(output)
                        latencyMs = if (matcher.find()) {
                            matcher.group(1)?.toDoubleOrNull()
                        } else {
                            ((System.nanoTime() - startNs) / 1_000_000.0)
                        }
                        break
                    } else if (!exited) {
                        proc.destroyForcibly()
                    }
                } catch (_: Throwable) {
                    break
                }
                if (attempt < 2) {
                    try {
                        Thread.sleep(75)
                    } catch (_: Throwable) {
                    }
                }
            }

            // 2) Fallback to Java ICMP/TCP-7 reachability probe if `/system/bin/ping` is restricted by OEM SELinux
            if (!reachable) {
                try {
                    val startNs = System.nanoTime()
                    if (InetAddress.getByName(cleanIp).isReachable(1000)) {
                        reachable = true
                        latencyMs = (System.nanoTime() - startNs) / 1_000_000.0
                    }
                } catch (_: Throwable) {
                }
            }

            val res = Arguments.createMap().apply {
                putString("address", cleanIp)
                putBoolean("reachable", reachable)
                if (latencyMs != null) {
                    putDouble("latency_ms", Math.round(latencyMs * 10.0) / 10.0)
                } else {
                    putNull("latency_ms")
                }
            }
            promise.resolve(res)
        }
    }

    @ReactMethod
    fun storageGet(key: String, promise: Promise) {
        try {
            promise.resolve(vault.getAppValue(key))
        } catch (e: Throwable) {
            promise.reject("STORAGE_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun storageSet(key: String, value: String?, promise: Promise) {
        try {
            vault.setAppValue(key, value)
            promise.resolve(true)
        } catch (e: Throwable) {
            promise.reject("STORAGE_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun clipboardRead(promise: Promise) {
        reactCtx.runOnUiQueueThread {
            try {
                val cm = reactCtx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val text = cm.primaryClip?.getItemAt(0)?.coerceToText(reactCtx)?.toString().orEmpty()
                promise.resolve(text)
            } catch (e: Throwable) {
                promise.resolve("")
            }
        }
    }

    @ReactMethod
    fun clipboardWrite(text: String, promise: Promise) {
        reactCtx.runOnUiQueueThread {
            try {
                val cm = reactCtx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("NexusWAN", text))
                promise.resolve(true)
            } catch (e: Throwable) {
                promise.reject("CLIPBOARD_ERROR", e.message, e)
            }
        }
    }

    private fun insetsToWritableMap(insets: SafeInsetsDp): WritableMap =
        Arguments.createMap().apply {
            putDouble("top", insets.top.toDouble())
            putDouble("bottom", insets.bottom.toDouble())
            putDouble("left", insets.left.toDouble())
            putDouble("right", insets.right.toDouble())
        }

    private fun snapshotToWritableMap(snap: VpnRuntimeSnapshot): WritableMap {
        val prepared = VpnService.prepare(reactCtx) == null
        return Arguments.createMap().apply {
            putBoolean("prepared", prepared)
            putBoolean("connected", snap.connected)
            if (snap.activeProfileId != null) putString("active_profile_id", snap.activeProfileId) else putNull("active_profile_id")
            if (snap.activeNetworkName != null) putString("active_network_name", snap.activeNetworkName) else putNull("active_network_name")
            if (snap.interfaceName != null) putString("interface_name", snap.interfaceName) else putNull("interface_name")
            if (snap.assignedIp != null) putString("assigned_ip", snap.assignedIp) else putNull("assigned_ip")
            if (snap.lastError != null) putString("last_error", snap.lastError) else putNull("last_error")
        }
    }

    private fun emitEvent(eventName: String, params: WritableMap) {
        if (!reactCtx.hasActiveReactInstance()) return
        try {
            reactCtx
                .getJSModule(DeviceEventManagerModule.RCTDeviceEventEmitter::class.java)
                .emit(eventName, params)
        } catch (_: Throwable) {
        }
    }

    companion object {
        private const val VPN_PREPARE_REQUEST_CODE = 19420
        private const val NOTIF_PERMISSION_REQUEST_CODE = 19421
        private val IPV4_LITERAL_REGEX = Pattern.compile("^(\\d{1,3}\\.){3}\\d{1,3}$")
        private val PING_TIME_REGEX = Pattern.compile("time[=<]([0-9.]+)\\s*ms", Pattern.CASE_INSENSITIVE)
    }
}
