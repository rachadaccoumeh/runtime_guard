package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * Reads the boot state from 2 sources: the values that the bootloader
 * gives to the system, and a hardware key attestation.
 *
 * Limit: this is a local signal. A rooted device can change the system
 * values and, with more work, the attestation. Only a server check (key
 * attestation or Play Integrity) can prove a locked bootloader.
 */
internal object BootloaderCheck {
    private const val VERIFIED_BOOT_STATE = "ro.boot.verifiedbootstate"
    private const val FLASH_LOCKED = "ro.boot.flash.locked"
    private const val DEVICE_STATE = "ro.boot.vbmeta.device_state"

    /** The state of a locked device that runs the system of its maker. */
    private const val VERIFIED = "green"

    /** The signals that a locked device gives only because of the key of its system. */
    private val OTHER_KEY_SIGNALS = setOf("verified_boot_yellow", "attested_boot_self_signed")

    fun check(config: NativeConfigMessage): CheckResultMessage {
        val values = BootValues(
            verifiedBootState = systemProperty(VERIFIED_BOOT_STATE),
            flashLocked = systemProperty(FLASH_LOCKED),
            deviceState = systemProperty(DEVICE_STATE),
        )
        val attested = BootAttestation.read()
        if (values.isEmpty && attested == null) {
            return result(Threat.BOOTLOADER, CheckState.UNKNOWN, "boot_state_unreadable")
        }
        return judge(values, attested, config.androidTrustedBootKeys.map(IntegrityCheck::normalizeHash).toSet())
    }

    /**
     * A trusted key removes only the signals of the key. Each sign of an
     * unlocked device stays, from both sources.
     */
    internal fun judge(
        values: BootValues,
        attested: BootAttestation.RootOfTrust?,
        trustedKeys: Set<String>,
    ): CheckResultMessage {
        val signals = signals(values) + attested?.let(BootAttestation::signals).orEmpty()
        val otherSignals = signals - OTHER_KEY_SIGNALS
        return when {
            trustedKeys.isEmpty() || signals == otherSignals -> verdict(Threat.BOOTLOADER, signals)
            attested == null -> verdict(Threat.BOOTLOADER, otherSignals, listOf("boot_key_unreadable"))
            !attested.isLockedWithOtherKey -> verdict(Threat.BOOTLOADER, signals)
            attested.verifiedBootKey in trustedKeys -> verdict(Threat.BOOTLOADER, otherSignals)
            // A wrong value in the configuration must not report every user of that system as a threat.
            !trustedKeys.all(IntegrityCheck::isSha256Hex) ->
                verdict(Threat.BOOTLOADER, otherSignals, listOf("bad_hash_configuration"))
            else -> verdict(Threat.BOOTLOADER, signals)
        }
    }

    data class BootValues(val verifiedBootState: String, val flashLocked: String, val deviceState: String) {
        val isEmpty get() = verifiedBootState.isEmpty() && flashLocked.isEmpty() && deviceState.isEmpty()
    }

    /** A value that is empty gives no signal: the device does not report it. */
    fun signals(values: BootValues): List<String> = buildList {
        val state = values.verifiedBootState.lowercase()
        if (state.isNotEmpty() && state != VERIFIED) add("verified_boot_$state")
        if (values.flashLocked == "0") add("flash_unlocked")
        if (values.deviceState.equals("unlocked", ignoreCase = true)) add("device_state_unlocked")
    }
}
