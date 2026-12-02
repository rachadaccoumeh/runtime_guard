package dev.runtimeguard.runtime_guard.checks

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.view.accessibility.AccessibilityManager
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds enabled accessibility services that can read or control the
 * screen, are not part of the system and do not declare themselves as an
 * assistive tool.
 *
 * Limit: "assistive tool" is a declaration of the service itself.
 */
internal object AccessibilityCheck {
    private const val SYSTEM_FLAGS = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP

    fun check(context: Context): CheckResultMessage {
        val manager = context.getSystemService(AccessibilityManager::class.java)
            ?: return result(Threat.RISKY_ACCESSIBILITY_SERVICE, CheckState.UNKNOWN, "no_accessibility_manager")
        val risky = manager
            .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .filter(::isRisky)
            .map { "service:${it.id}" }
        return verdict(Threat.RISKY_ACCESSIBILITY_SERVICE, risky)
    }

    private fun isRisky(service: AccessibilityServiceInfo): Boolean {
        val applicationFlags = service.resolveInfo?.serviceInfo?.applicationInfo?.flags ?: 0
        val isSystem = (applicationFlags and SYSTEM_FLAGS) != 0
        val isTool = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && service.isAccessibilityTool
        val capabilities = service.capabilities
        val canReadScreen =
            (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0
        val canControlScreen =
            (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES) != 0
        return !isSystem && !isTool && (canReadScreen || canControlScreen)
    }
}
