package dev.runtimeguard.runtime_guard.checks

import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Reads the boot state that the secure hardware writes into the
 * attestation certificate of a new key, and the app that the system
 * writes into it.
 *
 * The value is read on the device, so it is a local signal. A server
 * that verifies the certificate chain gives the proof.
 */
internal object BootAttestation {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "runtime_guard_boot_probe"
    private const val KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17"
    private const val CHALLENGE_SIZE = 16

    /** After a failed read, the next one waits this many times as long as the failure took. */
    private const val WAIT_FACTOR = 60

    /** The longest wait: one hour. A device that slept during a read makes the failure look very slow. */
    private const val MAX_WAIT_MILLIS = 3_600_000L

    /** Positions of the two lists in the key description. */
    private const val SOFTWARE_ENFORCED_INDEX = 6
    private const val HARDWARE_ENFORCED_INDEX = 7
    private const val ROOT_OF_TRUST_TAG = 704
    private const val APPLICATION_ID_TAG = 709

    /**
     * The system stops at 1024 bytes, by its own estimate, and leaves out
     * the apps that do not fit. Below this size nothing was left out.
     */
    private const val MAX_COMPLETE_SIZE = 512

    /** The boot state value of a locked device that runs the system of its maker. */
    private const val BOOT_STATE_VERIFIED = 0

    /** The boot state value of a locked device that runs a system with another key. */
    private const val BOOT_STATE_SELF_SIGNED = 1
    private val BOOT_STATE_NAMES = mapOf(BOOT_STATE_SELF_SIGNED to "self_signed", 2 to "unverified", 3 to "failed")

    /**
     * @property verifiedBootKey the hash of the key that signs the system, in hex
     * @property verifiedBootHash the hash of the system that started, in hex. Null when the device gives none
     */
    data class RootOfTrust(
        val isDeviceLocked: Boolean,
        val verifiedBootState: Int,
        val verifiedBootKey: String,
        val verifiedBootHash: String? = null,
    ) {
        val isLockedWithOtherKey get() = isDeviceLocked && verifiedBootState == BOOT_STATE_SELF_SIGNED

        /** True when the device verified its system, with the key of the maker or with another one. */
        val isSystemVerified get() = verifiedBootState == BOOT_STATE_VERIFIED || verifiedBootState == BOOT_STATE_SELF_SIGNED
    }

    /**
     * The app that asked for the key. The system server finds it by the
     * user id of the process, not from data of the app.
     *
     * @property certificateHashes SHA-256 in hex, of the first app only. After a key change it is the oldest certificate
     * @property isComplete false when the system can have left out an app with the same user id
     */
    data class ApplicationId(
        val packageNames: Set<String>,
        val certificateHashes: Set<String>,
        val isComplete: Boolean,
    )

    /** From the last [read] that had an answer. Null before it, and when the certificate has no such entry. */
    @Volatile
    var applicationId: ApplicationId? = null
        private set

    private val lock = Any()
    private var cached: RootOfTrust? = null
    private var nextRead = 0L

    /**
     * Returns null when the device gives no hardware answer. The boot
     * state cannot change while the process runs, so an answer is read one
     * time. A failure can be short, so a later call tries again. A slow
     * failure makes that wait longer: with a slow read in each scan, no
     * scan would end in its time.
     *
     * @param now a clock in milliseconds that also counts the sleep of the device
     */
    fun read(
        now: () -> Long = SystemClock::elapsedRealtime,
        extension: () -> ByteArray? = ::attestationExtension,
    ): RootOfTrust? = synchronized(lock) {
        cached?.let { return it }
        val start = now()
        if (start < nextRead) return null
        cached = runCatching {
            val value = extension()
            parseApplicationId(value)?.let { applicationId = it }
            parseRootOfTrust(value)
        }.getOrNull()
        val end = now()
        nextRead = end + ((end - start) * WAIT_FACTOR).coerceAtMost(MAX_WAIT_MILLIS)
        cached
    }

    fun signals(rootOfTrust: RootOfTrust): List<String> = buildList {
        if (!rootOfTrust.isDeviceLocked) add("attested_bootloader_unlocked")
        if (rootOfTrust.verifiedBootState != BOOT_STATE_VERIFIED) {
            add("attested_boot_" + (BOOT_STATE_NAMES[rootOfTrust.verifiedBootState] ?: "unknown_state"))
        }
    }

    /**
     * Finds the root of trust in the hardware-enforced list only. A value
     * in the software-enforced list is not from secure hardware.
     *
     * @param extension the certificate extension value, or null when the
     *   certificate has none
     */
    fun parseRootOfTrust(extension: ByteArray?): RootOfTrust? {
        if (extension == null) return null
        return runCatching {
            val rootOfTrust = entry(extension, HARDWARE_ENFORCED_INDEX, ROOT_OF_TRUST_TAG) ?: return null
            // Fields: boot key, device locked, boot state, and from newer versions a boot hash.
            val fields = DerReader(DerReader(rootOfTrust).next().content).all()
            RootOfTrust(
                isDeviceLocked = fields[1].content.single() != 0.toByte(),
                verifiedBootState = fields[2].content.last().toInt(),
                verifiedBootKey = fields[0].content.toHex(),
                // A device with no such value can write only zeros.
                verifiedBootHash = fields.getOrNull(3)?.content?.takeIf { hash -> hash.any { it != 0.toByte() } }?.toHex(),
            )
        }.getOrNull()
    }

    /**
     * The app is in the software-enforced list, because the system writes
     * it and not the secure hardware. An app with the user id of the
     * system gets a fixed name and no certificate, so that is no answer.
     */
    fun parseApplicationId(extension: ByteArray?): ApplicationId? {
        if (extension == null) return null
        return runCatching {
            val tagged = entry(extension, SOFTWARE_ENFORCED_INDEX, APPLICATION_ID_TAG) ?: return null
            val encoded = DerReader(tagged).next().content
            val (packages, hashes) = DerReader(DerReader(encoded).next().content).all()
            ApplicationId(
                packageNames = DerReader(packages.content).all()
                    .map { String(DerReader(it.content).next().content) }.toSet(),
                certificateHashes = DerReader(hashes.content).all().map { it.content.toHex() }.toSet(),
                isComplete = encoded.size <= MAX_COMPLETE_SIZE,
            ).takeIf { it.packageNames.isNotEmpty() && it.certificateHashes.isNotEmpty() }
        }.getOrNull()
    }

    /** The content of one entry of a list in the key description, or null when the list does not have it. */
    private fun entry(extension: ByteArray, listIndex: Int, tag: Int): ByteArray? {
        val keyDescription = DerReader(DerReader(extension).next().content).next().content
        val list = DerReader(keyDescription).all()[listIndex].content
        return DerReader(list).all().firstOrNull { it.isContextTag && it.tagNumber == tag }?.content
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun attestationExtension(): ByteArray? {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        try {
            val challenge = ByteArray(CHALLENGE_SIZE).also { SecureRandom().nextBytes(it) }
            val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).run {
                initialize(spec)
                generateKeyPair()
            }
            val certificate = keyStore.getCertificateChain(KEY_ALIAS)?.firstOrNull() as? X509Certificate
            return certificate?.getExtensionValue(KEY_DESCRIPTION_OID)
        } finally {
            runCatching { keyStore.deleteEntry(KEY_ALIAS) }
        }
    }
}
