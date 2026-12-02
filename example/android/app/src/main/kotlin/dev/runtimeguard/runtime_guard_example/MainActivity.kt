package dev.runtimeguard.runtime_guard_example

import android.Manifest
import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * The example reads one location, as an app with a check-in does. The
 * package itself never asks for a permission and never requests a
 * location: that is the work of the app.
 */
class MainActivity : FlutterActivity() {
    private val handler = Handler(Looper.getMainLooper())
    private var pendingReply: MethodChannel.Result? = null

    private val listener = object : LocationListener {
        override fun onLocationChanged(location: Location) = reply(describe(location))

        @Deprecated("Called by the system below Android 10.")
        override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) = Unit

        override fun onProviderEnabled(provider: String) = Unit

        override fun onProviderDisabled(provider: String) = Unit
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler { call, result ->
            when {
                call.method != "read" -> result.notImplemented()
                pendingReply != null -> result.success("A location read is in progress.")
                else -> {
                    pendingReply = result
                    if (hasPermission()) readLocation() else requestPermissions(PERMISSIONS, PERMISSION_REQUEST)
                }
            }
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != PERMISSION_REQUEST) return
        if (hasPermission()) readLocation() else reply("The location permission was refused.")
    }

    @SuppressLint("MissingPermission")
    private fun readLocation() {
        val manager = getSystemService(LocationManager::class.java)
        val provider = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
            .firstOrNull { runCatching { manager.isProviderEnabled(it) }.getOrDefault(false) }
        if (provider == null) return reply("The location of the device is off.")
        @Suppress("DEPRECATION")
        manager.requestSingleUpdate(provider, listener, Looper.getMainLooper())
        handler.postDelayed({ reply("No location in $TIME_LIMIT_SECONDS seconds.") }, TIME_LIMIT_SECONDS * 1000L)
    }

    private fun reply(text: String) {
        handler.removeCallbacksAndMessages(null)
        getSystemService(LocationManager::class.java).removeUpdates(listener)
        pendingReply?.success(text)
        pendingReply = null
    }

    private fun describe(location: Location) =
        "%.5f, %.5f (%s, accuracy %.0f m)".format(location.latitude, location.longitude, location.provider, location.accuracy)

    private fun hasPermission() = PERMISSIONS.any { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private companion object {
        const val CHANNEL = "runtime_guard_example/location"
        const val PERMISSION_REQUEST = 71
        const val TIME_LIMIT_SECONDS = 15
        val PERMISSIONS = arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
    }
}
