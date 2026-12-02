package dev.runtimeguard.runtime_guard

import android.app.Activity
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import java.util.function.Consumer

/**
 * Listeners for threats that are events, not a state that a scan can
 * read: screenshot, screen recording, ongoing call and clock change.
 *
 * All methods run on the main thread.
 */
internal class LiveMonitor(
    private val emit: (threat: Threat, state: CheckState, reason: String) -> Unit,
    private val onClockChanged: () -> Unit,
) : Application.ActivityLifecycleCallbacks {
    private val handler = Handler(Looper.getMainLooper())
    private var activity: Activity? = null
    private var threats: Set<Threat> = emptySet()

    private var screenshotCallback: Any? = null
    private var recordingCallback: Consumer<Int>? = null
    private var audioModeListener: Any? = null
    private var clockReceiver: BroadcastReceiver? = null
    private var lastCallState: Boolean? = null
    private val callPoll = object : Runnable {
        override fun run() {
            reportCall(audioManager()?.mode)
            handler.postDelayed(this, CALL_POLL_MILLISECONDS)
        }
    }

    fun attach(newActivity: Activity) {
        activity = newActivity
        newActivity.application.registerActivityLifecycleCallbacks(this)
        if (threats.isNotEmpty()) registerAll()
    }

    fun detach() {
        unregisterAll()
        activity?.application?.unregisterActivityLifecycleCallbacks(this)
        activity = null
    }

    fun start(newThreats: Set<Threat>) {
        unregisterAll()
        threats = newThreats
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
        Threat.ONGOING_CALL, Threat.TIME_SPOOFING -> null
        else -> "no_live_listener"
    }

    private fun registerAll() {
        val current = activity ?: return
        registerWindowListeners(current)
        if (Threat.ONGOING_CALL in threats) registerCallListener(current)
        if (Threat.TIME_SPOOFING in threats) registerClockReceiver(current)
    }

    private fun unregisterAll() {
        val current = activity ?: return
        unregisterWindowListeners(current)
        unregisterCallListener()
        clockReceiver?.let { runCatching { current.applicationContext.unregisterReceiver(it) } }
        clockReceiver = null
    }

    // The window listeners must not stay registered while the activity is stopped.

    private fun registerWindowListeners(current: Activity) {
        if (Threat.SCREENSHOT in threats && Build.VERSION.SDK_INT >= SCREENSHOT_API && screenshotCallback == null) {
            val callback = Activity.ScreenCaptureCallback {
                emit(Threat.SCREENSHOT, CheckState.DETECTED, "screenshot_taken")
            }
            current.registerScreenCaptureCallback(current.mainExecutor, callback)
            screenshotCallback = callback
        }
        if (Threat.SCREEN_RECORDING in threats && Build.VERSION.SDK_INT >= RECORDING_API && recordingCallback == null) {
            val callback = Consumer<Int> { state -> reportRecording(state) }
            reportRecording(current.windowManager.addScreenRecordingCallback(current.mainExecutor, callback))
            recordingCallback = callback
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

    private fun registerCallListener(current: Activity) {
        val manager = audioManager() ?: return
        lastCallState = null
        reportCall(manager.mode)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val listener = AudioManager.OnModeChangedListener { mode -> reportCall(mode) }
            manager.addOnModeChangedListener(current.mainExecutor, listener)
            audioModeListener = listener
        } else {
            handler.postDelayed(callPoll, CALL_POLL_MILLISECONDS)
        }
    }

    private fun unregisterCallListener() {
        handler.removeCallbacks(callPoll)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            (audioModeListener as? AudioManager.OnModeChangedListener)?.let {
                audioManager()?.removeOnModeChangedListener(it)
            }
        }
        audioModeListener = null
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

    override fun onActivityStarted(started: Activity) {
        if (started === activity) registerWindowListeners(started)
    }

    override fun onActivityStopped(stopped: Activity) {
        if (stopped === activity) unregisterWindowListeners(stopped)
    }

    override fun onActivityCreated(created: Activity, savedInstanceState: Bundle?) = Unit
    override fun onActivityResumed(resumed: Activity) = Unit
    override fun onActivityPaused(paused: Activity) = Unit
    override fun onActivitySaveInstanceState(saved: Activity, outState: Bundle) = Unit
    override fun onActivityDestroyed(destroyed: Activity) = Unit

    internal companion object {
        private const val SCREENSHOT_API = 34
        private const val RECORDING_API = 35
        private const val CALL_POLL_MILLISECONDS = 2000L

        fun isCallMode(mode: Int): Boolean =
            mode == AudioManager.MODE_IN_CALL ||
                mode == AudioManager.MODE_IN_COMMUNICATION ||
                mode == AudioManager.MODE_RINGTONE
    }
}
