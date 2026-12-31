package io.nexuswan.mobile.vpn

import android.net.VpnService

object NativeWireGuard {
    init {
        System.loadLibrary("nexuswan_android")
    }

    @JvmStatic
    external fun nativeGenerateKeypair(): String

    @JvmStatic
    external fun nativeStartTunnelSpec(
        vpnService: VpnService,
        tunFd: Int,
        privateKey: String,
        specJson: String,
    ): Long

    @JvmStatic
    external fun nativeUpdateTopology(handle: Long, specJson: String): Boolean

    @JvmStatic
    external fun nativeSwapTunFd(handle: Long, newTunFd: Int): Boolean

    @JvmStatic
    external fun nativeGetMetricsJson(handle: Long): String

    @JvmStatic
    external fun nativeStopTunnel(handle: Long)
}
