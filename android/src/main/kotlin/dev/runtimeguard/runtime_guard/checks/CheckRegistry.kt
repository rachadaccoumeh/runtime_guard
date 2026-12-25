package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/** Maps each threat to its check and runs checks safely. */
internal object CheckRegistry {
    private val checks: Map<Threat, ThreatCheck> = mapOf(
        Threat.PRIVILEGED_ACCESS to { context, _ -> RootCheck.check(context) },
        Threat.HOOKS to { context, _ -> HookCheck.check(context) },
        Threat.DEBUG to { context, _ -> DebugCheck.check(context) },
        Threat.SIMULATOR to { context, _ -> EmulatorCheck.check(context) },
        Threat.APP_INTEGRITY to IntegrityCheck::check,
        Threat.UNOFFICIAL_STORE to InstallSourceCheck::check,
        Threat.OBFUSCATION_ISSUES to { _, _ -> ObfuscationCheck.check() },
        Threat.DEVICE_BINDING to { context, _ -> KeystoreCheck.checkDeviceBinding(context) },
        Threat.SECURE_HARDWARE_NOT_AVAILABLE to { context, _ -> KeystoreCheck.checkSecureHardware(context) },
        Threat.SYSTEM_VPN to { context, _ -> NetworkCheck.checkVpn(context) },
        Threat.PROXY to { context, _ -> NetworkCheck.checkProxy(context) },
        Threat.UNSECURE_WIFI to { context, _ -> NetworkCheck.checkWifi(context) },
        Threat.DEV_MODE to { context, _ -> DeveloperSettingsCheck.checkDeveloperMode(context) },
        Threat.ADB_ENABLED to { context, _ -> DeveloperSettingsCheck.checkAdb(context) },
        Threat.TIME_SPOOFING to TimeCheck::check,
        Threat.LOCATION_SPOOFING to { context, _ -> LocationCheck.check(context) },
        Threat.AUTOMATION to { context, _ -> AutomationCheck.check(context) },
        Threat.RISKY_ACCESSIBILITY_SERVICE to AccessibilityCheck::check,
        Threat.MALWARE to SuspiciousAppCheck::check,
        Threat.BOOTLOADER to { _, config -> BootloaderCheck.check(config) },
        Threat.PASSCODE to { context, _ -> ScreenLockCheck.check(context) },
        Threat.MULTI_INSTANCE to { context, _ -> MultiInstanceCheck.check(context) },
    )

    /** Threats that only a live listener can report. */
    private val unsupportedReasons: Map<Threat, String> = mapOf(
        Threat.SCREENSHOT to "live_event_only",
        Threat.SCREEN_RECORDING to "live_event_only",
        Threat.ONGOING_CALL to "live_event_only",
    )

    /** Runs one check. */
    fun run(threat: Threat, context: Context, config: NativeConfigMessage): CheckResultMessage {
        val check = checks[threat]
            ?: return result(threat, CheckState.NOT_SUPPORTED, unsupportedReasons[threat] ?: "not_available")
        return guarded(threat) { check(context, config) }
    }

    /** A check that throws gives "unknown": an error is never reported as "clean", and never stops the app. */
    internal fun guarded(threat: Threat, check: () -> CheckResultMessage): CheckResultMessage = try {
        check()
    } catch (error: Throwable) {
        result(threat, CheckState.UNKNOWN, "error:${error.javaClass.simpleName}")
    }
}
