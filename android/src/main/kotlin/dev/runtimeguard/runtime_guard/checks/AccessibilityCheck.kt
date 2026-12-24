package dev.runtimeguard.runtime_guard.checks

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds enabled accessibility services that can read or control the
 * screen, are not part of the system and do not declare themselves as an
 * assistive tool.
 *
 * The system list leaves out some enabled services: before Android 14 a
 * service with no feedback type, and each service while a test tool
 * suppresses them. So the check also reads the system setting. It can keep
 * the name of a removed service, so the Dart side counts a service that is
 * only there as weak.
 *
 * Limit: "assistive tool" is a declaration of the service itself.
 */
internal object AccessibilityCheck {
    private const val SYSTEM_FLAGS = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val manager = context.getSystemService(AccessibilityManager::class.java)
            ?: return result(Threat.RISKY_ACCESSIBILITY_SERVICE, CheckState.UNKNOWN, "no_accessibility_manager")
        val enabled = manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        val risky = enabled.filter(::isRisky).map { "service:${it.id}" }
        val notListed = runCatching {
            val setting = Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            notListed(
                setting,
                listedIds = enabled.mapNotNull { it.id },
                safeIds = { manager.installedAccessibilityServiceList.filterNot(::isRisky).mapNotNull { it.id } },
            )
        }.getOrNull()
        val leftOver = notListed.orEmpty().filter { context.isSurelyNotInstalled(AcceptedApps.packageOf(it)) }.toSet()
        val (signals, unreadable) = AcceptedApps.remove(risky + notListed.orEmpty(), config.androidAcceptedApps, leftOver) {
            IntegrityCheck.certificateHashes(context.packageManager, it)
        }
        return verdict(
            Threat.RISKY_ACCESSIBILITY_SERVICE,
            signals,
            if (notListed == null) unreadable + "service_setting_unreadable" else unreadable,
        )
    }

    /**
     * The services of the setting that the system list leaves out.
     *
     * @param setting service names with ":" between them, or null for none
     * @param safeIds the installed services that are not risky. The system
     *   can also leave out such a service for a short time.
     */
    internal fun notListed(setting: String?, listedIds: List<String>, safeIds: () -> List<String>): List<String> {
        val missing = setting.orEmpty().split(':').filter { '/' in it }.map(::shortId).toSet() -
            listedIds.map(::shortId).toSet()
        if (missing.isEmpty()) return emptyList()
        return (missing - safeIds().map(::shortId).toSet()).map { "service_not_listed:$it" }
    }

    /** "com.a/com.a.Service" and "com.a/.Service" are the same service. */
    private fun shortId(id: String): String {
        val packageName = id.substringBefore('/')
        return id.replaceFirst("/$packageName.", "/.")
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
