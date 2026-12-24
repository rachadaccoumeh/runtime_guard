package dev.runtimeguard.runtime_guard

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.location.Location
import android.os.PersistableBundle
import dev.runtimeguard.runtime_guard.checks.CheckRegistry
import dev.runtimeguard.runtime_guard.checks.CheckRunner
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
import io.flutter.embedding.engine.plugins.lifecycle.HiddenLifecycleReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.awaitAll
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
    private val wantedProtections = WantedProtections()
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
        wantedProtections.clear()
        scope.cancel()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        wantedProtections.restore { it.apply(binding.activity, true) }
        liveMonitor.attach(binding.activity, (binding.lifecycle as HiddenLifecycleReference).lifecycle)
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
        return threats
            .map { threat -> startCheck(threat, config) }
            .awaitAll()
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

    /**
     * Takes the time at once, and writes the file off the main thread. The
     * write is not in [scope]: it must also run when the engine ends now.
     */
    override fun setTrustedTime(serverEpochMilliseconds: Long) {
        TimeCheck.setTrustedTime(serverEpochMilliseconds)
        CheckRunner.dispatcher.asExecutor().execute { TimeCheck.saveTrustedTime(applicationContext) }
    }

    override fun setScreenCaptureBlocked(blocked: Boolean): Boolean =
        protect(WindowProtection.SCREEN_CAPTURE, blocked)

    override fun setOverlayWindowsBlocked(blocked: Boolean): Boolean =
        protect(WindowProtection.OVERLAY_WINDOWS, blocked)

    override fun setScreenControlBlocked(blocked: Boolean): Boolean =
        protect(WindowProtection.SCREEN_CONTROL, blocked)

    /** Android: setScreenCaptureBlocked also hides the app in the recent-apps view. */
    override fun setAppSwitcherCovered(covered: Boolean): Boolean = false

    /** Android has no expiry for a clip. */
    override fun copySensitive(text: String, expiryMilliseconds: Long): Boolean {
        val clip = ClipData.newPlainText("", text)
        // The value of ClipDescription.EXTRA_IS_SENSITIVE, which exists from Android 13. Earlier versions ignore it.
        clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
        applicationContext.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        return true
    }

    /** Off the main thread: it waits for a check that makes a key. */
    override suspend fun resetDeviceBinding() =
        withContext(CheckRunner.dispatcher) { KeystoreCheck.resetDeviceBinding(applicationContext) }

    override suspend fun installSource(): InstallSourceMessage =
        withContext(CheckRunner.dispatcher) { InstallSourceReader.read(applicationContext) }

    override suspend fun deviceId(existingId: String?): DeviceIdMessage =
        withContext(CheckRunner.dispatcher) { DeviceIdReader.read(applicationContext, existingId) }

    override suspend fun installedApp(packageName: String): InstalledAppMessage? =
        withContext(CheckRunner.dispatcher) { InstalledAppReader.read(applicationContext, packageName) }

    override suspend fun appSigners(): List<String> = withContext(CheckRunner.dispatcher) {
        IntegrityCheck.certificateHashes(applicationContext.packageManager, applicationContext.packageName).toList()
    }

    override fun closeApp() {
        activity?.finishAndRemoveTask()
        exitProcess(0)
    }

    private fun protect(protection: WindowProtection, blocked: Boolean): Boolean {
        wantedProtections.set(protection, blocked)
        return activity?.let { protection.apply(it, blocked) } ?: false
    }

    private fun startCheck(threat: Threat, config: NativeConfigMessage) =
        CheckRunner.start(threat, config) { CheckRegistry.run(threat, applicationContext, config) }

    /** The check reads and writes a file, so it runs off the main thread. */
    private fun recheckTime() {
        val config = lastConfig ?: return
        scope.launch { send(startCheck(Threat.TIME_SPOOFING, config).await()) }
    }

    /**
     * The check reads the installed apps, so it runs off the main thread.
     * A check that throws gives "unknown": an error in a listener must
     * never stop the app.
     */
    private fun recheckLocation(location: Location) {
        scope.launch {
            val result = withContext(CheckRunner.dispatcher) {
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
