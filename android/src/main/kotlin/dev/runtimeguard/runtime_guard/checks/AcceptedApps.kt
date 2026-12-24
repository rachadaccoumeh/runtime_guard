package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.AcceptedAppMessage

/** The other apps that the configuration accepts. */
internal object AcceptedApps {
    /**
     * Removes the signals of the accepted apps. An app with an accepted
     * name whose certificate cannot be compared gives no signal but an
     * unreadable source: a wrong value in the configuration must not
     * report the users of an honest app as a threat.
     *
     * @param signals reasons that end with a package name, or with the
     *   name of a service ("package/class")
     * @param leftOver the signals about an app that is surely not
     *   installed. They stay: no app is there to accept.
     * @param signersOf the certificate hashes of an installed app, empty
     *   when they cannot be read
     * @return the signals that stay, and the unreadable sources
     */
    fun remove(
        signals: List<String>,
        accepted: List<AcceptedAppMessage>,
        leftOver: Set<String> = emptySet(),
        signersOf: (packageName: String) -> Set<String>,
    ): Pair<List<String>, List<String>> {
        val unreadable = mutableSetOf<String>()
        val kept = signals.filter { signal ->
            val packageName = packageOf(signal)
            val entries = accepted.filter { it.packageName == packageName }
            if (entries.isEmpty()) return@filter true
            if (entries.any { it.certificateHash == null }) return@filter false
            val hashes = entries.mapNotNull { it.certificateHash }.map(IntegrityCheck::normalizeHash)
            val signers = signersOf(packageName)
            when {
                hashes.any(signers::contains) -> return@filter false
                !hashes.all(IntegrityCheck::isSha256Hex) -> unreadable += "bad_hash_configuration"
                signers.isEmpty() && signal in leftOver -> return@filter true
                signers.isEmpty() -> unreadable += "accepted_app_certificate_unreadable"
                else -> return@filter true
            }
            false
        }
        return kept to unreadable.toList()
    }

    fun packageOf(signal: String): String = signal.substringAfterLast(':').substringBefore('/')
}
