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
 * attestation certificate of a new key.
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

    /** Position of the hardware-enforced list in the key description. */
    private const val HARDWARE_ENFORCED_INDEX = 7
    private const val ROOT_OF_TRUST_TAG = 704

    /** The boot state value of a locked device that runs the system of its maker. */
    private const val BOOT_STATE_VERIFIED = 0

    /** The boot state value of a locked device that runs a system with another key. */
    private const val BOOT_STATE_SELF_SIGNED = 1
    private val BOOT_STATE_NAMES = mapOf(BOOT_STATE_SELF_SIGNED to "self_signed", 2 to "unverified", 3 to "failed")

    /** @property verifiedBootKey the hash of the key that signs the system, in hex */
    data class RootOfTrust(val isDeviceLocked: Boolean, val verifiedBootState: Int, val verifiedBootKey: String) {
        val isLockedWithOtherKey get() = isDeviceLocked && verifiedBootState == BOOT_STATE_SELF_SIGNED
    }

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
        cached = runCatching { parseRootOfTrust(extension()) }.getOrNull()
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
            val keyDescription = DerReader(DerReader(extension).next().content).next().content
            val hardwareEnforced = DerReader(keyDescription).all()[HARDWARE_ENFORCED_INDEX].content
            val tagged = DerReader(hardwareEnforced).all()
                .firstOrNull { it.isContextTag && it.tagNumber == ROOT_OF_TRUST_TAG }
                ?: return null
            // Fields: boot key, device locked, boot state, and from newer versions a boot hash.
            val fields = DerReader(DerReader(tagged.content).next().content).all()
            RootOfTrust(
                isDeviceLocked = fields[1].content.single() != 0.toByte(),
                verifiedBootState = fields[2].content.last().toInt(),
                verifiedBootKey = fields[0].content.joinToString("") { "%02x".format(it) },
            )
        }.getOrNull()
    }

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
