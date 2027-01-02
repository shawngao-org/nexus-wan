package io.nexuswan.mobile.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import io.nexuswan.mobile.MainActivity
import io.nexuswan.mobile.R
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

data class VpnRuntimeSnapshot(
    val connected: Boolean = false,
    val activeProfileId: String? = null,
    val activeNetworkName: String? = null,
    val interfaceName: String? = null,
    val assignedIp: String? = null,
    val lastError: String? = null,
    val attemptId: Long = 0L,
)

class NexusWanVpnService : VpnService() {

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
                val specJson = intent.getStringExtra(EXTRA_SPEC_JSON).orEmpty()
                val attemptId = intent.getLongExtra(EXTRA_ATTEMPT_ID, 0L)
                    .takeIf { it > 0L } ?: nextAttemptId()
                // Promote to foreground immediately on main thread so Android 8+ 5s FGS budget never times out
                // while Keystore / DNS / JNI setup executes on `serviceExecutor`.
                promoteForeground("正在连接...", "初始化加密组网隧道")
                serviceExecutor.execute {
                    handleConnect(profileId, specJson, attemptId)
                }
            }
            ACTION_HOT_RELOAD -> {
                val profileId = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
                val specJson = intent.getStringExtra(EXTRA_SPEC_JSON).orEmpty()
                serviceExecutor.execute {
                    handleHotReload(profileId, specJson)
                }
            }
            ACTION_DISCONNECT -> {
                serviceExecutor.execute {
                    handleDisconnect(stopSelfService = true)
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        serviceExecutor.execute {
            handleDisconnect(stopSelfService = true)
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        val self = this
        serviceExecutor.execute {
            val shouldCleanup = synchronized(serviceLock) {
                activeService === self
            }
            if (shouldCleanup) {
                handleDisconnect(stopSelfService = false)
            }
        }
        super.onDestroy()
    }

    private fun handleConnect(profileId: String, specJson: String, attemptId: Long) {
        synchronized(serviceLock) {
            activeService = this
            try {
                val spec = PublicTunnelSpecData.fromJson(specJson)
                val vault = KeystoreVault(applicationContext)
                val privateKey = vault.loadPrivateKey(profileId)

                val primaryCidr = spec.addresses.firstOrNull()?.let { parseIpv4Cidr(it) }
                    ?: throw IllegalArgumentException("专网配置缺少有效的虚拟 IPv4 地址")

                val prevSnap = runtimeSnapshot
                val switchedFromProfileId =
                    if (prevSnap.connected && !prevSnap.activeProfileId.isNullOrBlank() && prevSnap.activeProfileId != profileId) {
                        prevSnap.activeProfileId
                    } else {
                        null
                    }

                // Tear down any previous active session cleanly first
                stopNativeHandleLocked()
                if (switchedFromProfileId != null) {
                    notifyServerDisconnectAsync(applicationContext, switchedFromProfileId, onFinished = null)
                }

                promoteForeground(spec.networkName, primaryCidr.address)

                val detachedTunFd = establishTunFd(spec, primaryCidr)
                val handle = NativeWireGuard.nativeStartTunnelSpec(
                    this,
                    detachedTunFd,
                    privateKey,
                    specJson,
                )
                if (handle == 0L) {
                    throw IllegalStateException("启动隧道加密数据面核心失败")
                }

                nativeHandle = handle
                currentSpec = spec
                updateSnapshot(
                    VpnRuntimeSnapshot(
                        connected = true,
                        activeProfileId = profileId,
                        activeNetworkName = spec.networkName,
                        interfaceName = "tun0",
                        assignedIp = primaryCidr.address,
                        lastError = null,
                        attemptId = attemptId,
                    ),
                )
            } catch (e: Throwable) {
                if (activeService === this) {
                    activeService = null
                }
                stopNativeHandleLocked()
                updateSnapshot(
                    VpnRuntimeSnapshot(
                        connected = false,
                        lastError = e.message ?: "建立专网隧道失败",
                        attemptId = attemptId,
                    ),
                )
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun handleHotReload(profileId: String, specJson: String) {
        synchronized(serviceLock) {
            val activeHandle = nativeHandle
            val prevSpec = currentSpec
            val snap = runtimeSnapshot
            if (activeHandle == 0L || prevSpec == null || !snap.connected || snap.activeProfileId != profileId) {
                return
            }

            try {
                val nextSpec = PublicTunnelSpecData.fromJson(specJson)
                if (prevSpec.canPatchInPlace(nextSpec)) {
                    val primaryCidr = nextSpec.addresses.firstOrNull()?.let { parseIpv4Cidr(it) }
                        ?: throw IllegalArgumentException("热更新配置缺少有效的虚拟 IPv4 地址")
                    var tunOk = true
                    if (prevSpec.needsTunSwap(nextSpec)) {
                        val newTunFd = establishTunFd(nextSpec, primaryCidr)
                        tunOk = NativeWireGuard.nativeSwapTunFd(activeHandle, newTunFd)
                    }
                    if (tunOk) {
                        if (nextSpec.isTailscaleMesh) {
                            NativeWireGuard.nativeUpdateTopology(activeHandle, specJson)
                        }
                        currentSpec = nextSpec
                        promoteForeground(nextSpec.networkName, primaryCidr.address)
                        updateSnapshot(snap.copy(activeNetworkName = nextSpec.networkName, lastError = null))
                        return
                    }
                }
            } catch (_: Throwable) {
                // Fall back to full reconnect below
            }

            handleConnect(profileId, specJson, nextAttemptId())
        }
    }

    private fun handleDisconnect(stopSelfService: Boolean) {
        val disconnectedProfileId: String?
        synchronized(serviceLock) {
            if (activeService === this) {
                activeService = null
            }
            val prev = runtimeSnapshot
            disconnectedProfileId = if (prev.connected) prev.activeProfileId else null
            stopNativeHandleLocked()
            updateSnapshot(VpnRuntimeSnapshot(connected = false, attemptId = prev.attemptId))
            if (stopSelfService) {
                stopForegroundCompat()
            }
        }

        if (!disconnectedProfileId.isNullOrBlank()) {
            notifyServerDisconnectAsync(applicationContext, disconnectedProfileId) {
                if (stopSelfService && activeService == null && !runtimeSnapshot.connected) {
                    stopSelf()
                }
            }
        } else if (stopSelfService && activeService == null && !runtimeSnapshot.connected) {
            stopSelf()
        }
    }

    private fun notifyServerDisconnectAsync(
        appCtx: Context,
        profileId: String,
        onFinished: (() -> Unit)?,
    ) {
        Thread {
            try {
                val rawProfiles = KeystoreVault(appCtx).getAppValue("nxw_mobile_profiles_v1")
                if (!rawProfiles.isNullOrBlank()) {
                    val arr = JSONArray(rawProfiles)
                    var serverUrl = ""
                    var deviceToken = ""
                    for (i in 0 until arr.length()) {
                        val item = arr.optJSONObject(i) ?: continue
                        if (item.optString("profile_id") == profileId) {
                            serverUrl = item.optString("server_url").trim().trimEnd('/')
                            deviceToken = item.optString("device_token").trim()
                            break
                        }
                    }
                    if (serverUrl.isNotEmpty() && deviceToken.isNotEmpty()) {
                        val conn = (URL("$serverUrl/api/v1/client/tunnel/disconnect").openConnection() as HttpURLConnection)
                        try {
                            conn.requestMethod = "POST"
                            conn.connectTimeout = 1800
                            conn.readTimeout = 1800
                            conn.doOutput = true
                            conn.setRequestProperty("Content-Type", "application/json")
                            conn.setRequestProperty("X-Device-Token", deviceToken)
                            conn.outputStream.use { os ->
                                os.write("{}".toByteArray(Charsets.UTF_8))
                            }
                            conn.responseCode
                        } finally {
                            conn.disconnect()
                        }
                    }
                }
            } catch (_: Throwable) {
                // Best-effort disconnect telemetry; server fallback handles offline timeout
            } finally {
                onFinished?.invoke()
            }
        }.apply {
            name = "nxw-disconnect-notify"
            isDaemon = true
            start()
        }
    }

    private fun stopNativeHandleLocked() {
        val handle = nativeHandle
        nativeHandle = 0L
        currentSpec = null
        if (handle != 0L) {
            try {
                NativeWireGuard.nativeStopTunnel(handle)
            } catch (_: Throwable) {
            }
        }
    }

    private fun establishTunFd(spec: PublicTunnelSpecData, primaryCidr: CidrV4): Int {
        val builder = Builder()
            .setSession("NexusWAN - ${spec.networkName}")
            .setMtu(spec.mtu)
            .addAddress(primaryCidr.address, primaryCidr.prefixLength)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val addedRoutes = HashSet<String>()
        if (primaryCidr.prefixLength in 1..31) {
            val directKey = "${primaryCidr.networkAddress}/${primaryCidr.prefixLength}"
            builder.addRoute(primaryCidr.networkAddress, primaryCidr.prefixLength)
            addedRoutes.add(directKey)
        }

        var hasIpv4ExitRoute = false
        for (rawRoute in spec.allowedIps) {
            val trimmed = rawRoute.trim()
            if (trimmed == "0.0.0.0/0") {
                hasIpv4ExitRoute = true
                // Split default routes preserve local LAN routing priorities cleanly on Android
                if (addedRoutes.add("0.0.0.0/1")) builder.addRoute("0.0.0.0", 1)
                if (addedRoutes.add("128.0.0.0/1")) builder.addRoute("128.0.0.0", 1)
                continue
            }
            val parsed = parseIpv4Cidr(trimmed) ?: continue
            val key = "${parsed.networkAddress}/${parsed.prefixLength}"
            if (addedRoutes.add(key)) {
                builder.addRoute(parsed.networkAddress, parsed.prefixLength)
            }
        }

        // Prevent dual-stack global IPv6 traffic bypass when an IPv4-only Exit Node (`0.0.0.0/0`) is active
        if (hasIpv4ExitRoute && spec.allowedIps.none { it.contains(':') }) {
            runCatching {
                builder.addAddress("fd00:6e78:7700::ffff", 128)
                builder.addRoute("2000::", 3)
            }
        }

        for (dnsIp in spec.dns) {
            val parsedDns = parseIpv4Cidr(dnsIp) ?: continue
            try {
                builder.addDnsServer(parsedDns.address)
            } catch (_: Throwable) {
            }
        }

        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val configurePi = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        builder.setConfigureIntent(configurePi)

        val pfd = builder.establish()
            ?: throw IllegalStateException("系统未授予 VPN 虚拟网卡权限或被其他 VPN 占用")
        return pfd.detachFd()
    }

    private fun promoteForeground(networkName: String, assignedIp: String) {
        ensureNotificationChannel()
        val notification = buildNotification(networkName, assignedIp)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "NexusWAN 专网连接状态",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "保持虚拟专网加密隧道在后台稳定运行"
                setShowBadge(false)
            }
            mgr.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(networkName: String, assignedIp: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPi = PendingIntent.getActivity(
            this,
            1,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val disconnectIntent = Intent(this, NexusWanVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val disconnectPi = PendingIntent.getService(
            this,
            2,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_shield)
            .setContentTitle("已连接专网 · $networkName")
            .setContentText("虚拟 IP: $assignedIp")
            .setContentIntent(contentPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, "断开连接", disconnectPi)
            .build()
    }

    companion object {
        const val ACTION_CONNECT = "io.nexuswan.mobile.action.CONNECT"
        const val ACTION_HOT_RELOAD = "io.nexuswan.mobile.action.HOT_RELOAD"
        const val ACTION_DISCONNECT = "io.nexuswan.mobile.action.DISCONNECT"

        const val EXTRA_PROFILE_ID = "profile_id"
        const val EXTRA_SPEC_JSON = "spec_json"
        const val EXTRA_ATTEMPT_ID = "attempt_id"

        private const val NOTIFICATION_CHANNEL_ID = "nexuswan_vpn_channel"
        private const val NOTIFICATION_ID = 10420

        private val serviceLock = Any()
        private val attemptCounter = AtomicLong(1L)
        private val serviceExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "nxw-vpn-service").apply { isDaemon = true }
        }

        @Volatile
        private var activeService: NexusWanVpnService? = null

        @Volatile
        private var nativeHandle: Long = 0L

        @Volatile
        private var currentSpec: PublicTunnelSpecData? = null

        @Volatile
        var runtimeSnapshot: VpnRuntimeSnapshot = VpnRuntimeSnapshot()
            private set

        private val listeners = CopyOnWriteArraySet<(VpnRuntimeSnapshot) -> Unit>()

        fun nextAttemptId(): Long = attemptCounter.getAndIncrement()

        fun prepareConnectAttempt(): Long {
            val id = nextAttemptId()
            val cur = runtimeSnapshot
            if (!cur.lastError.isNullOrBlank()) {
                runtimeSnapshot = cur.copy(lastError = null)
            }
            return id
        }

        fun addStateListener(listener: (VpnRuntimeSnapshot) -> Unit) {
            listeners.add(listener)
        }

        fun removeStateListener(listener: (VpnRuntimeSnapshot) -> Unit) {
            listeners.remove(listener)
        }

        private fun updateSnapshot(next: VpnRuntimeSnapshot) {
            runtimeSnapshot = next
            for (cb in listeners) {
                try {
                    cb(next)
                } catch (_: Throwable) {
                }
            }
        }

        fun readLiveMetricsJson(): JSONObject {
            val (h, snap) = synchronized(serviceLock) {
                Pair(nativeHandle, runtimeSnapshot)
            }
            if (h == 0L || !snap.connected) {
                return JSONObject().apply {
                    put("connected", false)
                    put("uptime_sec", 0)
                    put("rx_bytes", 0)
                    put("tx_bytes", 0)
                    put("rx_bps", 0)
                    put("tx_bps", 0)
                    put("packet_loss_pct", 0.0)
                }
            }
            return try {
                val raw = NativeWireGuard.nativeGetMetricsJson(h)
                JSONObject(raw).apply {
                    put("profile_id", snap.activeProfileId)
                    put("interface_name", snap.interfaceName)
                    put("assigned_ip", snap.assignedIp)
                }
            } catch (_: Throwable) {
                JSONObject().apply { put("connected", snap.connected) }
            }
        }
    }
}
