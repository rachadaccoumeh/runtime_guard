package dev.runtimeguard.runtime_guard

import android.app.Activity
import android.content.Context
import android.location.Location
import dev.runtimeguard.runtime_guard.checks.CheckRegistry
import dev.runtimeguard.runtime_guard.checks.DeviceIdReader
import dev.runtimeguard.runtime_guard.checks.InstallSourceReader
import dev.runtimeguard.runtime_guard.checks.InstalledAppReader
import dev.runtimeguard.runtime_guard.checks.IntegrityCheck
import dev.runtimeguard.runtime_guard.checks.KeystoreCheck
import dev.runtimeguard.runtime_guard.checks.LocationCheck
import dev.runtimeguard.runtime_guard.checks.TimeCheck
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.system.exitProcess

/** Connects the Dart API to the native checks, listeners and window protections. */
class RuntimeGuardPlugin :
    FlutterPlugin,
    ActivityAware,
    RuntimeGuardHostApi {
    private lateinit var applicationContext: Context
    private var flutterApi: RuntimeGuardFlutterApi? = null
    private var activity: Activity? = null
    private var scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var lastConfig: NativeConfigMessage? = null
    private val liveMonitor = LiveMonitor(
        emit = { threat, state, reason -> send(CheckResultMessage(threat, state, listOfNotNull(reason.ifEmpty { null }))) },
        onClockChanged = ::recheckTime,
        onMockStateChanged = ::recheckLocation,
    )

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        applicationContext = binding.applicationContext
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        flutterApi = RuntimeGuardFlutterApi(binding.binaryMessenger)
        RuntimeGuardHostApi.setUp(binding.binaryMessenger, this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        RuntimeGuardHostApi.setUp(binding.binaryMessenger, null)
        liveMonitor.stop()
        flutterApi = null
        scope.cancel()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        liveMonitor.attach(binding.activity)
    }

    override fun onDetachedFromActivity() {
        liveMonitor.detach()
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        onAttachedToActivity(binding)

    override fun onDetachedFromActivityForConfigChanges() = onDetachedFromActivity()

    override suspend fun runChecks(
        threats: List<Threat>,
        config: NativeConfigMessage,
    ): List<CheckResultMessage> {
        // Only the clock listener reads it. A check of its own (RuntimeGuardSecrets) must not replace it.
        if (Threat.TIME_SPOOFING in threats) lastConfig = config
        return withContext(Dispatchers.Default) {
            threats.map { CheckRegistry.run(it, applicationContext, config) }
        }
    }

    override fun startMonitoring(threats: List<Threat>) {
        liveMonitor.start(threats.toSet())
        threats.forEach { threat ->
            val unsupported = liveMonitor.unsupportedReason(threat)
            when {
                unsupported != null -> send(CheckResultMessage(threat, CheckState.NOT_SUPPORTED, listOf(unsupported)))
                // The listeners need a visible activity. Without one, nothing is watched.
                activity == null -> send(CheckResultMessage(threat, CheckState.UNKNOWN, listOf("no_activity")))
            }
        }
    }

    override fun stopMonitoring() = liveMonitor.stop()

    override fun setTrustedTime(serverEpochMilliseconds: Long) =
        TimeCheck.setTrustedTime(serverEpochMilliseconds)

    override fun setScreenCaptureBlocked(blocked: Boolean): Boolean =
        activity?.let { WindowProtections.setScreenCaptureBlocked(it, blocked) } ?: false

    override fun setOverlayWindowsBlocked(blocked: Boolean): Boolean =
        activity?.let { WindowProtections.setOverlayWindowsBlocked(it, blocked) } ?: false

    override fun setScreenControlBlocked(blocked: Boolean): Boolean =
        activity?.let { WindowProtections.setScreenControlBlocked(it, blocked) } ?: false

    /** Android: setScreenCaptureBlocked also hides the app in the recent-apps view. */
    override fun setAppSwitcherCovered(covered: Boolean): Boolean = false

    override fun resetDeviceBinding() = KeystoreCheck.resetDeviceBinding(applicationContext)

    override suspend fun installSource(): InstallSourceMessage =
        withContext(Dispatchers.Default) { InstallSourceReader.read(applicationContext) }

    override suspend fun deviceId(existingId: String?): DeviceIdMessage =
        withContext(Dispatchers.Default) { DeviceIdReader.read(applicationContext, existingId) }

    override suspend fun installedApp(packageName: String): InstalledAppMessage? =
        withContext(Dispatchers.Default) { InstalledAppReader.read(applicationContext, packageName) }

    override suspend fun appSigners(): List<String> = withContext(Dispatchers.Default) {
        runCatching {
            val info = applicationContext.packageManager
                .getPackageInfo(applicationContext.packageName, IntegrityCheck.SIGNER_FLAG)
            IntegrityCheck.certificateHashes(info).toList()
        }.getOrDefault(emptyList())
    }

    override fun closeApp() {
        activity?.finishAndRemoveTask()
        exitProcess(0)
    }

    private fun recheckTime() {
        val config = lastConfig ?: return
        send(CheckRegistry.run(Threat.TIME_SPOOFING, applicationContext, config))
    }

    /**
     * The check reads the installed apps, so it runs off the main thread.
     * A check that throws gives "unknown": an error in a listener must
     * never stop the app.
     */
    private fun recheckLocation(location: Location) {
        scope.launch {
            val result = withContext(Dispatchers.Default) {
                try {
                    LocationCheck.check(applicationContext, location)
                } catch (error: Throwable) {
                    CheckResultMessage(
                        Threat.LOCATION_SPOOFING,
                        CheckState.UNKNOWN,
                        listOf("error:${error.javaClass.simpleName}"),
                    )
                }
            }
            send(result)
        }
    }

    private fun send(result: CheckResultMessage) {
        val api = flutterApi ?: return
        scope.launch { runCatching { api.onResult(result) } }
    }
}
