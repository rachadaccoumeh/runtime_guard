package dev.runtimeguard.runtime_guard

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.media.AudioManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import dev.runtimeguard.runtime_guard.checks.LocationCheck
import java.util.function.Consumer

/**
 * Listeners for threats that are events, not a state that a scan can
 * read: screenshot, screen recording, ongoing call, clock change and
 * each new location.
 *
 * All methods run on the main thread.
 */
internal class LiveMonitor(
    private val emit: (threat: Threat, state: CheckState, reason: String) -> Unit,
    private val onClockChanged: () -> Unit,
    private val onMockStateChanged: (Location) -> Unit,
) : Application.ActivityLifecycleCallbacks {
    private val handler = Handler(Looper.getMainLooper())
    private var activity: Activity? = null
    private var isActivityStarted = false
    private var threats: Set<Threat> = emptySet()

    private var screenshotCallback: Any? = null
    private var recordingCallback: Consumer<Int>? = null
    private var audioModeListener: Any? = null
    private var clockReceiver: BroadcastReceiver? = null
    private var lastCallState: Boolean? = null
    private var isCallListenerActive = false
    private var locationListener: LocationListener? = null
    private var lastMockState: Boolean? = null
    private val callPoll = object : Runnable {
        override fun run() {
            reportCall(audioManager()?.mode)
            handler.postDelayed(this, CALL_POLL_MILLISECONDS)
        }
    }

    /**
     * @param lifecycle the one that Flutter gives. It is used when the activity
     *   of a host app has none of its own. For a Flutter fragment it is the one
     *   of the fragment, which starts later than the activity.
     */
    fun attach(newActivity: Activity, lifecycle: Lifecycle) {
        activity = newActivity
        // The plugin can get an activity that is already on the screen.
        val activityLifecycle = (newActivity as? LifecycleOwner)?.lifecycle ?: lifecycle
        isActivityStarted = activityLifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        newActivity.application.registerActivityLifecycleCallbacks(this)
        if (threats.isNotEmpty()) registerAll()
    }

    fun detach() {
        unregisterAll()
        activity?.application?.unregisterActivityLifecycleCallbacks(this)
        activity = null
        isActivityStarted = false
    }

    fun start(newThreats: Set<Threat>) {
        unregisterAll()
        threats = newThreats
        lastCallState = null
        registerAll()
    }

    fun stop() {
        unregisterAll()
        threats = emptySet()
    }

    /** Explains why a live threat has no listener on this device, or null when it has one. */
    fun unsupportedReason(threat: Threat): String? = when (threat) {
        Threat.SCREENSHOT -> if (Build.VERSION.SDK_INT < SCREENSHOT_API) "needs_android_14" else null
        Threat.SCREEN_RECORDING -> if (Build.VERSION.SDK_INT < RECORDING_API) "needs_android_15" else null
        Threat.ONGOING_CALL, Threat.TIME_SPOOFING, Threat.LOCATION_SPOOFING -> null
        else -> "no_live_listener"
    }

    private fun registerAll() {
        val current = activity ?: return
        // A scan also reads the clock, so a clock listener that fails gives no result of its own.
        if (Threat.TIME_SPOOFING in threats) runCatching { registerClockReceiver(current) }
        if (isActivityStarted) registerScreenListeners(current)
    }

    private fun unregisterAll() {
        val current = activity ?: return
        unregisterScreenListeners(current)
        clockReceiver?.let { runCatching { current.applicationContext.unregisterReceiver(it) } }
        clockReceiver = null
    }

    // The window, call and location listeners are registered only while the
    // activity is started. The window listeners must not stay registered
    // longer. The calls and the locations are no business of an app that is
    // not on the screen, and the system stops a background app after some
    // seconds, so a listener there loses changes.

    private fun registerScreenListeners(current: Activity) {
        registerWindowListeners(current)
        registerCallListener(current)
        registerLocationListener(current)
    }

    private fun unregisterScreenListeners(current: Activity) {
        unregisterWindowListeners(current)
        unregisterCallListener()
        unregisterLocationListener(current)
    }

    private fun registerWindowListeners(current: Activity) {
        if (Threat.SCREENSHOT in threats && Build.VERSION.SDK_INT >= SCREENSHOT_API && screenshotCallback == null) {
            guarded(Threat.SCREENSHOT, emit) {
                // An app can remove the permission. The system keeps a callback that it
                // refused, so without this line a second try would look like a success.
                current.enforceCallingOrSelfPermission(Manifest.permission.DETECT_SCREEN_CAPTURE, null)
                val callback = Activity.ScreenCaptureCallback {
                    emit(Threat.SCREENSHOT, CheckState.DETECTED, "screenshot_taken")
                }
                current.registerScreenCaptureCallback(current.mainExecutor, callback)
                screenshotCallback = callback
            }
        }
        if (Threat.SCREEN_RECORDING in threats && Build.VERSION.SDK_INT >= RECORDING_API && recordingCallback == null) {
            guarded(Threat.SCREEN_RECORDING, emit) {
                current.enforceCallingOrSelfPermission(Manifest.permission.DETECT_SCREEN_RECORDING, null)
                val callback = Consumer<Int> { state -> reportRecording(state) }
                reportRecording(current.windowManager.addScreenRecordingCallback(current.mainExecutor, callback))
                recordingCallback = callback
            }
        }
    }

    private fun unregisterWindowListeners(current: Activity) {
        if (Build.VERSION.SDK_INT >= SCREENSHOT_API) {
            (screenshotCallback as? Activity.ScreenCaptureCallback)?.let {
                runCatching { current.unregisterScreenCaptureCallback(it) }
            }
        }
        if (Build.VERSION.SDK_INT >= RECORDING_API) {
            recordingCallback?.let { runCatching { current.windowManager.removeScreenRecordingCallback(it) } }
        }
        screenshotCallback = null
        recordingCallback = null
    }

    private fun reportRecording(state: Int) {
        val visible = Build.VERSION.SDK_INT >= RECORDING_API &&
            state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE
        emit(
            Threat.SCREEN_RECORDING,
            if (visible) CheckState.DETECTED else CheckState.CLEAN,
            if (visible) "screen_recorded" else "",
        )
    }

    private fun audioManager(): AudioManager? = activity?.getSystemService(AudioManager::class.java)

    /** Reads the call state now, then listens for changes. */
    private fun registerCallListener(current: Activity) {
        if (Threat.ONGOING_CALL !in threats || isCallListenerActive) return
        val manager = audioManager() ?: return
        isCallListenerActive = guarded(Threat.ONGOING_CALL, emit) {
            val mode = manager.mode
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val listener = AudioManager.OnModeChangedListener { mode -> reportCall(mode) }
                manager.addOnModeChangedListener(current.mainExecutor, listener)
                audioModeListener = listener
            } else {
                handler.postDelayed(callPoll, CALL_POLL_MILLISECONDS)
            }
            reportCall(mode)
        }
        // The state is now "unknown", so the next state is a change.
        if (!isCallListenerActive) lastCallState = null
    }

    private fun unregisterCallListener() {
        handler.removeCallbacks(callPoll)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            (audioModeListener as? AudioManager.OnModeChangedListener)?.let {
                runCatching { audioManager()?.removeOnModeChangedListener(it) }
            }
        }
        audioModeListener = null
        isCallListenerActive = false
    }

    /** Reports only a change, so a poll does not repeat the same state. */
    private fun reportCall(mode: Int?) {
        val inCall = mode != null && isCallMode(mode)
        if (inCall == lastCallState) return
        lastCallState = inCall
        emit(
            Threat.ONGOING_CALL,
            if (inCall) CheckState.DETECTED else CheckState.CLEAN,
            if (inCall) "audio_mode:$mode" else "",
        )
    }

    private fun registerClockReceiver(current: Activity) {
        if (clockReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) = onClockChanged()
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_TIME_CHANGED)
            addAction(Intent.ACTION_TIMEZONE_CHANGED)
        }
        // These are protected system broadcasts: only the system can send them.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            current.applicationContext.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
            current.applicationContext.registerReceiver(receiver, filter)
        }
        clockReceiver = receiver
    }

    /**
     * Listens to each location that the device gives to an app, with no
     * request of its own, so it uses no extra power. It needs a location
     * permission that the app already has: without one, only the scan
     * reports.
     */
    // A missing permission is an exception that runCatching handles.
    @SuppressLint("MissingPermission")
    private fun registerLocationListener(current: Activity) {
        if (Threat.LOCATION_SPOOFING !in threats || locationListener != null) return
        val manager = current.getSystemService(LocationManager::class.java) ?: return
        lastMockState = null
        // All methods are written out: old Android versions have no default for them.
        val listener = object : LocationListener {
            override fun onLocationChanged(location: Location) = reportLocation(location)
            override fun onProviderEnabled(provider: String) = Unit
            override fun onProviderDisabled(provider: String) = Unit

            @Deprecated("The system no longer calls it.")
            override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) = Unit
        }
        val isRegistered = runCatching {
            manager.requestLocationUpdates(LocationManager.PASSIVE_PROVIDER, 0L, 0f, listener, Looper.getMainLooper())
        }.isSuccess
        if (isRegistered) locationListener = listener
    }

    private fun unregisterLocationListener(current: Activity) {
        val listener = locationListener ?: return
        runCatching { current.getSystemService(LocationManager::class.java)?.removeUpdates(listener) }
        locationListener = null
    }

    /**
     * Reports only a change between a real and a mock location. At
     * registration the system gives the last stored location, which can
     * be old: an old location must not set the state.
     */
    private fun reportLocation(location: Location) {
        if (!LocationCheck.isRecent(location)) return
        val isMock = LocationCheck.isMock(location)
        if (isMock == lastMockState) return
        lastMockState = isMock
        onMockStateChanged(location)
    }

    override fun onActivityStarted(started: Activity) {
        if (started !== activity) return
        isActivityStarted = true
        registerScreenListeners(started)
    }

    override fun onActivityStopped(stopped: Activity) {
        if (stopped !== activity) return
        isActivityStarted = false
        unregisterScreenListeners(stopped)
    }

    /**
     * The location listener needs a location permission. The permission
     * window pauses the activity and does not stop it, so a permission
     * that the user gives after the start is seen here.
     */
    override fun onActivityResumed(resumed: Activity) {
        if (resumed === activity && isActivityStarted) registerLocationListener(resumed)
    }

    override fun onActivityCreated(created: Activity, savedInstanceState: Bundle?) = Unit
    override fun onActivityPaused(paused: Activity) = Unit
    override fun onActivitySaveInstanceState(saved: Activity, outState: Bundle) = Unit
    override fun onActivityDestroyed(destroyed: Activity) = Unit

    internal companion object {
        private const val SCREENSHOT_API = 34
        private const val RECORDING_API = 35
        private const val CALL_POLL_MILLISECONDS = 2000L

        /**
         * Runs one registration and tells if it worked. An error makes only
         * this threat "unknown": it must not stop the other listeners, and in
         * a lifecycle callback it would stop the app.
         */
        fun guarded(
            threat: Threat,
            emit: (Threat, CheckState, String) -> Unit,
            registration: () -> Unit,
        ): Boolean = try {
            registration()
            true
        } catch (error: Throwable) {
            emit(threat, CheckState.UNKNOWN, "error:${error.javaClass.simpleName}")
            false
        }

        /** The redirect modes (Android 13 and later) are a call whose sound goes to another device. */
        fun isCallMode(mode: Int): Boolean =
            mode == AudioManager.MODE_IN_CALL ||
                mode == AudioManager.MODE_IN_COMMUNICATION ||
                mode == AudioManager.MODE_RINGTONE ||
                mode == AudioManager.MODE_CALL_REDIRECT ||
                mode == AudioManager.MODE_COMMUNICATION_REDIRECT
    }
}
