package dev.runtimeguard.runtime_guard.checks

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds enabled accessibility services that can read, picture or control
 * the screen, are not part of the system and do not declare themselves as
 * an assistive tool. A service that only gets the pressed keys or the typed
 * text is a different reason, which the Dart side counts as weak: honest
 * apps that change keys also need this.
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
        val risky = enabled.filter(::isRisky).map { "service:${it.id}" } +
            enabled.filter { !isRisky(it) && readsInput(it) }.map { "input_service:${it.id}" }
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

    private fun isRisky(service: AccessibilityServiceInfo): Boolean =
        !isTrusted(service) && canUseScreen(service.capabilities, Build.VERSION.SDK_INT)

    private fun readsInput(service: AccessibilityServiceInfo): Boolean =
        !isTrusted(service) && canReadInput(service.capabilities, service.eventTypes)

    /** A service of the system, or one that declares itself as an assistive tool. */
    private fun isTrusted(service: AccessibilityServiceInfo): Boolean {
        val applicationFlags = service.resolveInfo?.serviceInfo?.applicationInfo?.flags ?: 0
        val isSystem = (applicationFlags and SYSTEM_FLAGS) != 0
        val isTool = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && service.isAccessibilityTool
        return isSystem || isTool
    }

    /** True for a service that reads the content of the screen, takes pictures of it (Android 11) or touches it. */
    internal fun canUseScreen(capabilities: Int, androidVersion: Int): Boolean {
        val always = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT or
            AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES
        val screenshot = if (androidVersion >= Build.VERSION_CODES.R) {
            AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT
        } else {
            0
        }
        return capabilities and (always or screenshot) != 0
    }

    /** True for a service that gets the pressed keys, or the text that the user types. */
    internal fun canReadInput(capabilities: Int, eventTypes: Int): Boolean =
        capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_REQUEST_FILTER_KEY_EVENTS != 0 ||
            eventTypes and AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED != 0
}
