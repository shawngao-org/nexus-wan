package io.nexuswan.mobile.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress

data class PublicTunnelSpecData(
    val networkId: String,
    val networkName: String,
    val driverType: String,
    val configVersion: Int,
    val topologyHash: String,
    val addresses: List<String>,
    val dns: List<String>,
    val mtu: Int,
    val serverPublicKey: String,
    val presharedKey: String,
    val endpoint: String,
    val allowedIps: List<String>,
    val persistentKeepalive: Int,
) {
    val isTailscaleMesh: Boolean
        get() = driverType.equals("headscale", ignoreCase = true) || driverType.equals("tailscale", ignoreCase = true)

    fun canPatchInPlace(other: PublicTunnelSpecData): Boolean {
        if (networkId != other.networkId ||
            isTailscaleMesh != other.isTailscaleMesh ||
            addresses != other.addresses ||
            mtu != other.mtu
        ) {
            return false
        }
        return if (isTailscaleMesh) {
            true
        } else {
            serverPublicKey == other.serverPublicKey &&
                presharedKey == other.presharedKey &&
                endpoint == other.endpoint
        }
    }

    fun needsTunSwap(other: PublicTunnelSpecData): Boolean {
        return allowedIps != other.allowedIps || dns != other.dns
    }

    companion object {
        fun fromJson(rawJson: String): PublicTunnelSpecData {
            val obj = JSONObject(rawJson)
            return PublicTunnelSpecData(
                networkId = obj.optString("network_id", ""),
                networkName = obj.optString("network_name", "NexusWAN"),
                driverType = obj.optString("driver_type", "wireguard").trim().ifEmpty { "wireguard" },
                configVersion = obj.optInt("config_version", 1),
                topologyHash = obj.optString("topology_hash", ""),
                addresses = jsonArrayToStrings(obj.optJSONArray("addresses")),
                dns = jsonArrayToStrings(obj.optJSONArray("dns")),
                mtu = obj.optInt("mtu", 1420).coerceIn(1280, 1500),
                serverPublicKey = obj.optString("server_public_key", "").trim(),
                presharedKey = if (obj.isNull("preshared_key")) "" else obj.optString("preshared_key", "").trim(),
                endpoint = obj.optString("endpoint", "").trim(),
                allowedIps = jsonArrayToStrings(obj.optJSONArray("allowed_ips")),
                persistentKeepalive = obj.optInt("persistent_keepalive", 25).coerceIn(10, 300),
            )
        }

        private fun jsonArrayToStrings(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            val list = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) {
                val item = arr.optString(i, "").trim()
                if (item.isNotEmpty()) list.add(item)
            }
            return list
        }
    }
}

data class CidrV4(val address: String, val networkAddress: String, val prefixLength: Int)

fun parseIpv4Cidr(raw: String): CidrV4? {
    val trimmed = raw.trim()
    if (trimmed.isEmpty() || trimmed.contains(':')) return null
    val slashIdx = trimmed.indexOf('/')
    val ipPart = if (slashIdx >= 0) trimmed.substring(0, slashIdx).trim() else trimmed
    val prefix = if (slashIdx >= 0) {
        trimmed.substring(slashIdx + 1).trim().toIntOrNull() ?: return null
    } else {
        32
    }
    if (prefix !in 0..32) return null

    val octets = ipPart.split('.')
    if (octets.size != 4) return null
    var ipInt = 0L
    for (part in octets) {
        val v = part.toIntOrNull() ?: return null
        if (v !in 0..255) return null
        ipInt = (ipInt shl 8) or v.toLong()
    }

    val mask = if (prefix == 0) 0L else (-1L shl (32 - prefix)) and 0xFFFFFFFFL
    val netInt = ipInt and mask
    val netStr = "${(netInt shr 24) and 0xFF}.${(netInt shr 16) and 0xFF}.${(netInt shr 8) and 0xFF}.${netInt and 0xFF}"

    val parsed = InetAddress.getByName(ipPart)
    if (parsed !is Inet4Address) return null

    return CidrV4(address = ipPart, networkAddress = netStr, prefixLength = prefix)
}
