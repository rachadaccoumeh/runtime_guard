package dev.runtimeguard.runtime_guard.checks

import android.annotation.TargetApi
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** VPN, proxy and Wi-Fi security of the active network. */
internal object NetworkCheck {
    private const val WIFI_READ_TIMEOUT_MILLISECONDS = 1500L

    fun checkVpn(context: Context): CheckResultMessage {
        val manager = connectivity(context)
        // No active network means no VPN. An active network with no
        // details cannot be judged.
        val network = manager.activeNetwork ?: return result(Threat.SYSTEM_VPN, CheckState.CLEAN)
        val capabilities = manager.getNetworkCapabilities(network)
            ?: return result(Threat.SYSTEM_VPN, CheckState.UNKNOWN, "network_details_unavailable")
        return verdict(
            Threat.SYSTEM_VPN,
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) listOf("vpn_transport") else emptyList(),
        )
    }

    /**
     * Limit: a transparent proxy and a proxy inside a VPN are not visible.
     *
     * A tool that reads HTTPS traffic needs a certificate that the user
     * adds to the system. A company device and some filter apps add one
     * too, so the Dart side counts this signal as weak.
     *
     * A fixed private DNS server gets the name of each server that the app
     * contacts, and it can give false addresses. An ad blocker and a company
     * device also use one, so this signal is weak too. Its name is not in the
     * reason, because some DNS services put a user identifier in it.
     */
    fun checkProxy(context: Context): CheckResultMessage {
        val manager = connectivity(context)
        val userCertificates = hasUserCertificate()
        return verdict(
            Threat.PROXY,
            buildList {
                if (manager.defaultProxy != null) add("system_proxy")
                if (userCertificates == true) add("user_certificate")
                if (hasFixedPrivateDns(manager)) add("private_dns_server")
            },
            if (userCertificates == null) listOf("user_certificates_unreadable") else emptyList(),
        )
    }

    /** True when the active network uses a private DNS server with a fixed name. Android 9 and later. */
    private fun hasFixedPrivateDns(manager: ConnectivityManager): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            manager.getLinkProperties(manager.activeNetwork)?.privateDnsServerName != null

    /** True when the user added a certificate authority. Null when the store cannot be read. */
    private fun hasUserCertificate(): Boolean? = runCatching {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        store.aliases().asSequence().any { it.startsWith("user:") }
    }.getOrNull()

    fun checkWifi(context: Context): CheckResultMessage {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return result(Threat.UNSECURE_WIFI, CheckState.NOT_SUPPORTED, "needs_android_12")
        }
        val manager = connectivity(context)
        val network = manager.activeNetwork
        return classifyWifi(
            hasNetwork = network != null,
            isWifi = manager.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
            securityType = { currentWifiSecurityType(context) },
        )
    }

    /**
     * @param isWifi null when the system gives no details for the network
     * @param securityType is read only for a Wi-Fi network
     */
    internal fun classifyWifi(hasNetwork: Boolean, isWifi: Boolean?, securityType: () -> Int?): CheckResultMessage {
        if (!hasNetwork) return result(Threat.UNSECURE_WIFI, CheckState.CLEAN)
        if (isWifi == null) return result(Threat.UNSECURE_WIFI, CheckState.UNKNOWN, "network_details_unavailable")
        if (!isWifi) return result(Threat.UNSECURE_WIFI, CheckState.CLEAN)
        return when (securityType()) {
            null, WifiInfo.SECURITY_TYPE_UNKNOWN -> result(Threat.UNSECURE_WIFI, CheckState.UNKNOWN, "security_type_unavailable")
            WifiInfo.SECURITY_TYPE_OPEN -> result(Threat.UNSECURE_WIFI, CheckState.DETECTED, "open_network")
            WifiInfo.SECURITY_TYPE_WEP -> result(Threat.UNSECURE_WIFI, CheckState.DETECTED, "wep_network")
            else -> result(Threat.UNSECURE_WIFI, CheckState.CLEAN)
        }
    }

    private fun connectivity(context: Context): ConnectivityManager =
        context.getSystemService(ConnectivityManager::class.java)

    /**
     * Waits a short time for the Wi-Fi details. Call it on a background
     * thread. The callback has no location flag: the system then removes
     * the network name and keeps the security type, and it records no
     * location use of the app.
     */
    @TargetApi(Build.VERSION_CODES.S)
    private fun currentWifiSecurityType(context: Context): Int? {
        val manager = connectivity(context)
        val securityType = AtomicReference<Int?>(null)
        val received = CountDownLatch(1)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                val wifiInfo = capabilities.transportInfo as? WifiInfo ?: return
                securityType.set(wifiInfo.currentSecurityType)
                received.countDown()
            }
        }
        // Not a second connection with no internet, for example of this app to a camera or a printer.
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        manager.registerNetworkCallback(request, callback)
        try {
            received.await(WIFI_READ_TIMEOUT_MILLISECONDS, TimeUnit.MILLISECONDS)
        } finally {
            manager.unregisterNetworkCallback(callback)
        }
        return securityType.get()
    }
}
