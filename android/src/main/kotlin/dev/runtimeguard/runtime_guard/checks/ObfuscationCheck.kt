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
    /**
     * Not the full name of the class: a code shrinker can rewrite a text
     * that is the full name of a class to its new name, and the names would
     * then always be equal.
     */
    private const val SOURCE_NAME = "ObfuscationCanary"

    fun check(): CheckResultMessage = verdict(
        Threat.OBFUSCATION_ISSUES,
        if (ObfuscationCanary::class.java.name.endsWith(SOURCE_NAME)) listOf("android_not_obfuscated") else emptyList(),
    )
}
