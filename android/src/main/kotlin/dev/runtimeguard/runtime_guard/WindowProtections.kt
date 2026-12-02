package dev.runtimeguard.runtime_guard

import android.app.Activity
import android.os.Build
import android.view.View
import android.view.WindowManager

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
