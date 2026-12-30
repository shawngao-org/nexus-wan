package io.nexuswan.mobile.vpn

import android.net.VpnService

object NativeWireGuard {
    init {
        System.loadLibrary("nexuswan_android")
    }

    @JvmStatic
    external fun nativeGenerateKeypair(): String

    @JvmStatic
    external fun nativeStartTunnel(
        vpnService: VpnService,
        tunFd: Int,
        privateKey: String,
        serverPublicKey: String,
        presharedKey: String,
        endpoint: String,
        keepaliveSec: Int,
    ): Long

    @JvmStatic
    external fun nativeSwapTunFd(handle: Long, newTunFd: Int): Boolean

    @JvmStatic
    external fun nativeGetMetricsJson(handle: Long): String

    @JvmStatic
    external fun nativeStopTunnel(handle: Long)
}
