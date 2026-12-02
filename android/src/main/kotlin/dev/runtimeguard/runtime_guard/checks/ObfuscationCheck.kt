package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * A class with no keep rule. A code shrinker renames it, so its name at
 * run time is different from the name in the source.
 */
internal class ObfuscationCanary

/** Detects a build where the code shrinker did not rename the classes. */
internal object ObfuscationCheck {
    private const val SOURCE_NAME = "dev.runtimeguard.runtime_guard.checks.ObfuscationCanary"

    fun check(): CheckResultMessage = verdict(
        Threat.OBFUSCATION_ISSUES,
        if (ObfuscationCanary::class.java.name == SOURCE_NAME) listOf("android_not_obfuscated") else emptyList(),
    )
}
