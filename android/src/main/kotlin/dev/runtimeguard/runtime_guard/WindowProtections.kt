package dev.runtimeguard.runtime_guard

import android.app.Activity
import android.os.Build
import android.view.View
import android.view.WindowManager
import java.lang.ref.WeakReference

/** The window protections that the app can ask for. */
internal enum class WindowProtection(val apply: (activity: Activity, blocked: Boolean) -> Boolean) {
    SCREEN_CAPTURE(WindowProtections::setScreenCaptureBlocked),
    OVERLAY_WINDOWS(WindowProtections::setOverlayWindowsBlocked),
    SCREEN_CONTROL(WindowProtections::setScreenControlBlocked),
    ;

    /**
     * True when the window already has the protection, for example because
     * the host app set it. The system does not tell if other windows are
     * hidden, and it tells the screen control value only while touches
     * through other windows are not dropped: they change that value too.
     */
    fun isOn(activity: Activity): Boolean = when (this) {
        SCREEN_CAPTURE ->
            activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        OVERLAY_WINDOWS -> activity.window.decorView.filterTouchesWhenObscured
        SCREEN_CONTROL -> Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
            !activity.window.decorView.filterTouchesWhenObscured &&
            activity.window.decorView.isAccessibilityDataSensitive
    }
}

/**
 * Keeps what the app asked for. An app can keep its Flutter engine while
 * Android makes a new activity: the window of that activity has no
 * protection, and the Dart code does not run again to set it.
 */
internal class WantedProtections {
    private val wanted = mutableSetOf<WindowProtection>()

    fun set(protection: WindowProtection, blocked: Boolean) {
        if (blocked) wanted += protection else wanted -= protection
    }

    operator fun contains(protection: WindowProtection): Boolean = protection in wanted

    /** Sets each wanted protection. One that fails does not stop the others. */
    fun restore(apply: (WindowProtection) -> Unit) = wanted.forEach { runCatching { apply(it) } }

    fun clear() = wanted.clear()
}

/**
 * Sets the protections on the window of the present activity.
 *
 * In a native app with a Flutter page, the window can stay after that page
 * is gone. The protections then stay on, and the Dart code can still remove
 * them. When the Flutter engine ends, nothing can ask for them any more, so
 * the ones that this class added go away. One that the host app set itself
 * stays, as far as the system tells it (see [WindowProtection.isOn]), and one
 * that another engine in the same activity wants stays too.
 *
 * Only the main thread uses it.
 */
internal class WindowProtector {
    private val wanted = WantedProtections()
    private val added = mutableSetOf<WindowProtection>()
    private var activity: Activity? = null

    /** The activity of the last attach. Weak: the system can end it at any time. */
    private var lastActivity = WeakReference<Activity>(null)

    fun attach(next: Activity) {
        if (lastActivity.get() !== next) added.clear()
        activity = next
        live += this
        lastActivity = WeakReference(next)
        wanted.restore { apply(it, next, true) }
    }

    fun detach() {
        activity = null
    }

    /** Returns false when no window has the protection now. */
    fun set(protection: WindowProtection, blocked: Boolean): Boolean {
        wanted.set(protection, blocked)
        val target = activity ?: lastActivity.get().takeIf { !blocked } ?: return false
        return apply(protection, target, blocked)
    }

    /** Not on a window that ends now: its content must not show for a moment. */
    fun release() {
        live -= this
        wanted.clear()
        val target = lastActivity.get()?.takeUnless { it.isFinishing || it.isDestroyed || it.isChangingConfigurations }
        if (target != null) {
            added.toList().forEach { protection ->
                val heir = live.firstOrNull { it.lastActivity.get() === target && protection in it.wanted }
                if (heir != null) heir.added += protection else runCatching { apply(protection, target, false) }
            }
        }
        added.clear()
    }

    private fun apply(protection: WindowProtection, target: Activity, blocked: Boolean): Boolean {
        val wasOn = protection.isOn(target)
        val isDone = protection.apply(target, blocked)
        if (!blocked) added -= protection else if (!wasOn && isDone) added += protection
        return isDone
    }

    private companion object {
        /** The protector of each engine that has or had an activity. */
        val live = mutableSetOf<WindowProtector>()
    }
}

/** Protections that change how the app window behaves. */
internal object WindowProtections {
    /** Hides the window content in screenshots, recordings and the recent-apps view. */
    fun setScreenCaptureBlocked(activity: Activity, blocked: Boolean): Boolean {
        if (blocked) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        return true
    }

    /**
     * Drops touches that pass through another window. On Android 12 and
     * later it also hides the windows that other apps draw over this app.
     */
    fun setOverlayWindowsBlocked(activity: Activity, blocked: Boolean): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            activity.window.setHideOverlayWindows(blocked)
        }
        activity.window.decorView.filterTouchesWhenObscured = blocked
        return true
    }

    /**
     * Lets only declared assistive tools read or control the screen.
     * Returns false below Android 14, which has no such protection.
     */
    fun setScreenControlBlocked(activity: Activity, blocked: Boolean): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return false
        activity.window.decorView.setAccessibilityDataSensitive(
            if (blocked) View.ACCESSIBILITY_DATA_SENSITIVE_YES else View.ACCESSIBILITY_DATA_SENSITIVE_AUTO,
        )
        return true
    }
}
