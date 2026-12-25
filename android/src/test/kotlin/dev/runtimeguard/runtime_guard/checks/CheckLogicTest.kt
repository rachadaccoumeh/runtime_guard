package dev.runtimeguard.runtime_guard.checks

import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.wifi.WifiInfo
import dev.runtimeguard.runtime_guard.AcceptedAppMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.DeviceIdKind
import dev.runtimeguard.runtime_guard.InstallSourceKind
import dev.runtimeguard.runtime_guard.Threat
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Tests for the parts of the checks that do not need a device. */
class CheckLogicTest {
    private val realPhone = EmulatorCheck.BuildValues(
        hardware = "qcom",
        manufacturer = "samsung",
        product = "dm1qxxx",
        model = "SM-S911B",
        fingerprint = "samsung/dm1qxxx/dm1q:14/UP1A.231005.007/S911BXXS3BXBD:user/release-keys",
        device = "dm1q",
        brand = "samsung",
        tags = "release-keys",
    )

    @Test
    fun `a real phone has no emulator signal`() {
        assertTrue(EmulatorCheck.buildSignals(realPhone).isEmpty())
    }

    @Test
    fun `emulator hardware alone is enough`() {
        val signals = EmulatorCheck.buildSignals(realPhone.copy(hardware = "ranchu"))

        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `the virtual device of google for its own system is found by its exact hardware name`() {
        assertTrue(EmulatorCheck.isEmulatorScore(EmulatorCheck.buildSignals(realPhone.copy(hardware = "cutf_cvm"))))
        assertTrue(EmulatorCheck.buildSignals(realPhone.copy(hardware = "cutf")).isEmpty())
    }

    @Test
    fun `one weak build word alone is not enough`() {
        val signals = EmulatorCheck.buildSignals(realPhone.copy(tags = "test-keys"))

        assertEquals(setOf("test_keys"), signals.keys)
        assertFalse(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `three weak build signals together are enough`() {
        val signals = EmulatorCheck.buildSignals(
            realPhone.copy(
                product = "sdk_gphone64_arm64",
                model = "Android SDK built for arm64",
                tags = "test-keys",
            ),
        )

        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `a phone with no emulator file and no emulator property has no signal`() {
        assertTrue(EmulatorCheck.fileSignals { false }.isEmpty())
        assertTrue(EmulatorCheck.propertySignals { key -> if (key == "ro.hardware.egl") "mali" else "" }.isEmpty())
    }

    @Test
    fun `one file of an app player is enough, also with the build values of a real phone`() {
        val signals = EmulatorCheck.buildSignals(realPhone) +
            EmulatorCheck.fileSignals { path -> path == "/system/bin/bstshutdown" }

        assertEquals(setOf("app_player_file:/system/bin/bstshutdown"), signals.keys)
        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `the graphics driver of an emulator is enough`() {
        val signals = EmulatorCheck.propertySignals { key -> if (key == "ro.hardware.egl") "emulation" else "" }

        assertEquals(setOf("emulated_graphics"), signals.keys)
        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `one file or one property of each known app player is enough`() {
        for (path in listOf("/system/bin/ldinit", "/init.nox.rc", "/dev/bstgmd")) {
            val signals = EmulatorCheck.fileSignals { it == path }

            assertEquals(setOf("app_player_file:$path"), signals.keys)
            assertTrue(EmulatorCheck.isEmulatorScore(signals))
        }
        for (key in listOf("ro.bst.ime_listener_port", "nemud.player_version", "init.svc.nemuinit")) {
            val signals = EmulatorCheck.propertySignals { if (it == key) "1" else "" }

            assertEquals(setOf("app_player_property:$key"), signals.keys)
            assertTrue(EmulatorCheck.isEmulatorScore(signals))
        }
    }

    @Test
    fun `an emulator word inside a longer word does not match`() {
        assertFalse(EmulatorCheck.containsWord("equinox|handy|sandy", "nox"))
        assertFalse(EmulatorCheck.containsWord("equinox|handy|sandy", "andy"))
        assertTrue(EmulatorCheck.containsWord("google/nox/device", "nox"))
        assertTrue(EmulatorCheck.containsWord("sdk_gphone64_arm64", "sdk_gphone"))
        assertTrue(EmulatorCheck.containsWord("emulator64_arm64", "emulator"))
    }

    @Test
    fun `only a full sha-256 hash is accepted as a certificate hash`() {
        assertTrue(IntegrityCheck.isSha256Hex("ab".repeat(32)))
        assertFalse(IntegrityCheck.isSha256Hex("ab".repeat(20)))
        assertFalse(IntegrityCheck.isSha256Hex("zz".repeat(32)))
    }

    @Test
    fun `a source that cannot be read gives unknown, not clean`() {
        val unreadable = verdict(Threat.HOOKS, signals = emptyList(), unreadable = listOf("memory_map_unreadable"))
        val readable = verdict(Threat.HOOKS, signals = emptyList(), unreadable = emptyList())
        val found = verdict(Threat.HOOKS, signals = listOf("frida_thread"), unreadable = listOf("memory_map_unreadable"))

        assertEquals(CheckState.UNKNOWN, unreadable.state)
        assertEquals(CheckState.CLEAN, readable.state)
        assertEquals(CheckState.DETECTED, found.state)
        assertEquals(listOf("frida_thread", "unread:memory_map_unreadable"), found.reasons)
    }

    @Test
    fun `tracer process id is read from its status line only`() {
        assertEquals(0, DebugCheck.tracerPid("TracerPid:\t0"))
        assertEquals(4321, DebugCheck.tracerPid("TracerPid:\t4321"))
        assertNull(DebugCheck.tracerPid("Pid:\t4321"))
    }

    @Test
    fun `root mount lines are found`() {
        assertTrue(RootCheck.isRootMountLine("magisk /system/bin tmpfs ro 0 0"))
        assertTrue(RootCheck.isRootMountLine("tmpfs /debug_ramdisk tmpfs rw,seclabel 0 0"))
        assertFalse(RootCheck.isRootMountLine("/dev/block/dm-5 /system ext4 ro,seclabel 0 0"))
    }

    @Test
    fun `instrumentation thread names do not match common library threads`() {
        assertTrue(HookCheck.isInstrumentationThreadName("gum-js-loop"))
        assertTrue(HookCheck.isInstrumentationThreadName("pool-frida"))
        assertTrue(HookCheck.isInstrumentationThreadName("frida-gadget"))
        // "frida-eternal-agent": the system keeps 15 characters.
        assertTrue(HookCheck.isInstrumentationThreadName("frida-eternal-a"))
        assertFalse(HookCheck.isInstrumentationThreadName("gmain"))
        assertFalse(HookCheck.isInstrumentationThreadName("gdbus"))
        assertFalse(HookCheck.isInstrumentationThreadName("pool-spawner"))
    }

    @Test
    fun `instrumentation libraries are found in a memory map line`() {
        assertTrue(HookCheck.isInstrumentationMapping("7f00-7f10 r-xp 0 00:00 0 /data/local/tmp/frida-agent-64.so"))
        assertFalse(HookCheck.isInstrumentationMapping("7f00-7f10 r-xp 0 00:00 0 /system/lib64/libc.so"))
    }

    @Test
    fun `only executable memory from a memory file with an empty name is reported`() {
        fun line(permissions: String, path: String) = "7f8a1000-7f8a2000 $permissions 00000000 00:01 4321   $path"

        assertTrue(HookCheck.isUnnamedExecutableMemory(line("r-xs", "/memfd: (deleted)")))
        assertTrue(HookCheck.isUnnamedExecutableMemory(line("r-xp", "/memfd: (deleted)")))
        assertFalse(HookCheck.isUnnamedExecutableMemory(line("rw-s", "/memfd: (deleted)")))
        assertFalse(HookCheck.isUnnamedExecutableMemory(line("r-xs", "/memfd:jit-cache (deleted)")))
        assertFalse(HookCheck.isUnnamedExecutableMemory(line("r-xs", "/memfd:jit-zygote-cache (deleted)")))
        assertFalse(HookCheck.isUnnamedExecutableMemory(line("r-xp", "/apex/com.android.art/lib64/libart.so")))
        assertFalse(HookCheck.isUnnamedExecutableMemory("7f8a3000-7f8a4000 r-xp 00000000 00:00 0"))
        assertFalse(HookCheck.isUnnamedExecutableMemory("not a mapping"))
    }

    @Test
    fun `certificate hashes are compared without separators and case`() {
        assertEquals("ab12cd", IntegrityCheck.normalizeHash("AB:12:CD"))
        assertEquals("ab12cd", IntegrityCheck.normalizeHash("ab 12 cd"))
    }

    @Test
    fun `the system data folders of the app are accepted`() {
        val name = "com.example.app"

        assertTrue(MultiInstanceCheck.isOwnDataPath("/data/data/$name", name))
        assertTrue(MultiInstanceCheck.isOwnDataPath("/data/user/0/$name", name))
        assertTrue(MultiInstanceCheck.isOwnDataPath("/data/user/10/$name", name))
        assertTrue(MultiInstanceCheck.isOwnDataPath("/data/user_de/0/$name", name))
        assertTrue(MultiInstanceCheck.isOwnDataPath("/mnt/expand/5e0c-11aa/user/0/$name", name))
    }

    @Test
    fun `a data folder below a different app is not accepted`() {
        val name = "com.example.app"

        assertFalse(MultiInstanceCheck.isOwnDataPath("/data/data/com.host.cloner/virtual/data/user/0/$name", name))
        assertFalse(MultiInstanceCheck.isOwnDataPath("/data/user/0/com.host.cloner/parallel/0/$name", name))
        assertFalse(MultiInstanceCheck.isOwnDataPath("/data/user/0/com.example.application", name))
        assertFalse(MultiInstanceCheck.isOwnDataPath("/data/user/0/comXexample.app", name))
    }

    @Test
    fun `app code loaded from a private data area is found`() {
        // Flutter makes this copy itself, only in this folder.
        assertFalse(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/data/com.example.app/app_lib/libflutter.so", "com.example.app"))
        assertFalse(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/user/10/com.example.app/app_lib/libflutter.so", "com.example.app"))
        assertTrue(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/data/com.host.cloner/app_lib/libflutter.so", "com.example.app"))
        assertTrue(
            MultiInstanceCheck.isAppCodeInsidePrivateData(
                "/data/data/com.host.cloner/data/data/com.example.app/app_lib/libflutter.so", "com.example.app",
            ),
        )
        assertTrue(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/user/0/com.host.cloner/virtual/data/app/com.example.app/lib/libflutter.so", "com.example.app"))
        assertTrue(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/data/com.host.cloner/files/apps/com.example.app/base.apk", "com.example.app"))
    }

    @Test
    fun `app code loaded from the install area is normal`() {
        assertFalse(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/app/~~Ab12==/com.example.app-Cd34==/lib/arm64/libflutter.so", "com.example.app"))
        assertFalse(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/app/~~Ab12==/com.example.app-Cd34==/base.apk", "com.example.app"))
        assertFalse(MultiInstanceCheck.isAppCodeInsidePrivateData("/system/app/Example/base.apk", "com.example.app"))
        // A library that the app made itself in its own data is not app code of this rule.
        assertFalse(MultiInstanceCheck.isAppCodeInsidePrivateData("/data/user/0/com.example.app/files/libpatch.so", "com.example.app"))
    }

    @Test
    fun `a cloning source that gives no answer is named, a source with an answer is not`() {
        val starter = String::class.java

        assertEquals(
            emptyList(),
            MultiInstanceCheck.unreadableSources(listOf("/system/lib64/libc.so"), listOf("com.example.app"), starter),
        )
        assertEquals(emptyList(), MultiInstanceCheck.unreadableSources(emptyList(), emptyList(), starter))
        assertEquals(
            listOf("loaded_files_unreadable", "user_id_owners_unreadable", "screen_starter_unreadable"),
            MultiInstanceCheck.unreadableSources(null, null, null),
        )
    }

    @Test
    fun `a location source that gives no answer is named`() {
        assertEquals(
            emptyList(),
            LocationCheck.unreadableSources(
                hasNoRecentLocation = false,
                isMockAppSettingUnreadable = false,
                isLocationServiceUnreadable = false,
            ),
        )
        assertEquals(
            listOf("no_recent_location", "mock_app_setting_unreadable", "location_service_unreadable"),
            LocationCheck.unreadableSources(
                hasNoRecentLocation = true,
                isMockAppSettingUnreadable = true,
                isLocationServiceUnreadable = true,
            ),
        )
    }

    @Test
    fun `only the object of the system with no local interface is a normal location service`() {
        assertFalse(LocationCheck.isServiceObjectReplaced("android.os.BinderProxy", hasLocalInterface = false))
        assertTrue(LocationCheck.isServiceObjectReplaced("android.os.BinderProxy", hasLocalInterface = true))
        assertTrue(LocationCheck.isServiceObjectReplaced("com.example.host.BinderInvocationStub", hasLocalInterface = true))
        assertTrue(LocationCheck.isServiceObjectReplaced("com.example.host.BinderInvocationStub", hasLocalInterface = false))
    }

    @Test
    fun `a provider list without the passive provider is found, no list gives no signal`() {
        assertTrue(LocationCheck.isPassiveProviderMissing(listOf("gps", "network")))
        assertFalse(LocationCheck.isPassiveProviderMissing(listOf("passive", "network", "fused", "gps")))
        assertFalse(LocationCheck.isPassiveProviderMissing(listOf("passive")))
        assertFalse(LocationCheck.isPassiveProviderMissing(emptyList()))
        assertFalse(LocationCheck.isPassiveProviderMissing(null))
    }

    @Test
    fun `a creation time in the first second after the device start is not valid`() {
        assertTrue(LocationCheck.isCreationTimeInvalid(0))
        assertTrue(LocationCheck.isCreationTimeInvalid(277_000_000))
        assertFalse(LocationCheck.isCreationTimeInvalid(1_000_000_000))
        assertFalse(LocationCheck.isCreationTimeInvalid(86_400_000_000_000))
    }

    @Test
    fun `an app file in a private data area is found`() {
        assertTrue(MultiInstanceCheck.isInsidePrivateData("/data/user/0/com.host.cloner/virtual/app/base.apk"))
        assertTrue(MultiInstanceCheck.isInsidePrivateData("/data/data/com.host.cloner/app/base.apk"))
        assertFalse(MultiInstanceCheck.isInsidePrivateData("/data/app/~~Zm9v/com.example.app-YmFy/base.apk"))
        assertFalse(MultiInstanceCheck.isInsidePrivateData("/system/priv-app/Example/Example.apk"))
        assertFalse(MultiInstanceCheck.isInsidePrivateData(null))
    }

    @Test
    fun `a locked and verified device has no bootloader signal`() {
        val locked = BootloaderCheck.BootValues(verifiedBootState = "green", flashLocked = "1", deviceState = "locked")

        assertTrue(BootloaderCheck.signals(locked).isEmpty())
        assertFalse(locked.isEmpty)
        // Some phones of Huawei and Honor write it so.
        assertTrue(BootloaderCheck.signals(locked.copy(verifiedBootState = "GREEN")).isEmpty())
    }

    @Test
    fun `an unlocked bootloader gives each of its signals`() {
        val unlocked = BootloaderCheck.BootValues(verifiedBootState = "orange", flashLocked = "0", deviceState = "unlocked")

        assertEquals(
            listOf("verified_boot_orange", "flash_unlocked", "device_state_unlocked"),
            BootloaderCheck.signals(unlocked),
        )
    }

    @Test
    fun `boot values that the device does not report give no signal`() {
        val partial = BootloaderCheck.BootValues(verifiedBootState = "green", flashLocked = "", deviceState = "")
        val none = BootloaderCheck.BootValues(verifiedBootState = "", flashLocked = "", deviceState = "")

        assertTrue(BootloaderCheck.signals(partial).isEmpty())
        assertTrue(none.isEmpty)
    }

    private fun installedApp(
        name: String,
        permissions: Set<String> = emptySet(),
        isSystemApp: Boolean = false,
        granted: Set<String> = emptySet(),
        signers: Set<String> = emptySet(),
    ) = SuspiciousAppCheck.InstalledApp(name, isSystemApp, permissions, granted, signers)

    @Test
    fun `a blocked signer is reported for any package name and any source`() {
        val apps = listOf(
            installedApp("com.new.name", signers = setOf("aa", "bb"), isSystemApp = true),
            installedApp("com.other", signers = setOf("cc")),
        )

        val signals = SuspiciousAppCheck.signals(apps, emptySet(), emptyList(), setOf("com.android.vending"), setOf("bb"))

        assertEquals(listOf("blocked_signer:com.new.name"), signals)
    }

    @Test
    fun `a permission set that the app has gives a different reason than a set that it only requests`() {
        val riskySets = listOf(setOf("READ_SMS", "SYSTEM_ALERT_WINDOW"))
        val requested = setOf("READ_SMS", "SYSTEM_ALERT_WINDOW")
        val apps = listOf(
            installedApp("com.requested", permissions = requested, granted = setOf("READ_SMS")),
            installedApp("com.granted", permissions = requested, granted = requested),
        )

        val signals = SuspiciousAppCheck.signals(apps, emptySet(), riskySets, emptySet())

        assertEquals(listOf("risky_permissions:com.requested", "risky_permissions_granted:com.granted"), signals)
    }

    @Test
    fun `a blocked app is reported from any source`() {
        val apps = listOf(installedApp("com.bad.tool", isSystemApp = true))

        val signals = SuspiciousAppCheck.signals(apps, setOf("com.bad.tool"), emptyList(), setOf("com.android.vending"))

        assertEquals(listOf("blocked_app:com.bad.tool"), signals)
    }

    @Test
    fun `an app needs all permissions of one set to be reported`() {
        val riskySets = listOf(setOf("READ_SMS", "SYSTEM_ALERT_WINDOW"))
        val apps = listOf(
            installedApp("com.partial", permissions = setOf("READ_SMS")),
            installedApp("com.full", permissions = setOf("READ_SMS", "SYSTEM_ALERT_WINDOW", "INTERNET")),
        )

        val signals = SuspiciousAppCheck.signals(apps, emptySet(), riskySets, emptySet())

        assertEquals(listOf("risky_permissions:com.full"), signals)
    }

    @Test
    fun `the permission rule skips system apps and apps from a trusted source`() {
        val riskySets = listOf(setOf("READ_SMS"))
        val apps = listOf(
            installedApp("com.system", permissions = setOf("READ_SMS"), isSystemApp = true),
            installedApp("com.from.store", permissions = setOf("READ_SMS")),
            installedApp("com.sideloaded", permissions = setOf("READ_SMS")),
            installedApp("com.harmless"),
        )
        val asked = mutableListOf<String>()

        val signals = SuspiciousAppCheck.signals(apps, emptySet(), riskySets, setOf("com.android.vending")) { name ->
            asked += name
            "com.android.vending".takeIf { name == "com.from.store" }
        }

        assertEquals(listOf("risky_permissions:com.sideloaded"), signals)
        // Each question is a call to the system, so only an app that matches a set needs it.
        assertEquals(listOf("com.from.store", "com.sideloaded"), asked)
    }

    @Test
    fun `an app list that is missing, empty or cut is never a clean answer`() {
        assertEquals("app_list_unreadable", SuspiciousAppCheck.listProblem(isComplete = null, hasUserApp = false))
        assertEquals("no_visible_apps", SuspiciousAppCheck.listProblem(isComplete = true, hasUserApp = false))
        assertEquals("app_list_incomplete", SuspiciousAppCheck.listProblem(isComplete = false, hasUserApp = true))
        assertNull(SuspiciousAppCheck.listProblem(isComplete = true, hasUserApp = true))
    }

    @Test
    fun `an app that the system cut from the list is read alone`() {
        fun list(names: List<String>?, readOne: (String) -> String?) =
            AppList.complete(listOf("a", "b"), names, { it }, readOne).let { it.apps to it.isComplete }

        assertEquals(listOf("a", "b", "c") to true, list(listOf("a", "b", "c")) { it })
        assertEquals(listOf("a", "b") to true, list(listOf("b", "a")) { error("nothing is missing") })
        // The app was removed between the two calls.
        assertEquals(listOf("a", "b") to true, list(listOf("a", "b", "c")) { null })
        assertEquals(listOf("a", "b") to false, list(listOf("a", "b", "c")) { error("no answer") })
        assertEquals(listOf("a", "b") to false, list(null) { it })
    }

    @Test
    fun `a check that throws is unknown with the name of the error`() {
        val answer = CheckRegistry.guarded(Threat.HOOKS) { throw SecurityException() }

        assertEquals(CheckState.UNKNOWN, answer.state)
        assertEquals(listOf("error:SecurityException"), answer.reasons)
        assertEquals(CheckState.CLEAN, CheckRegistry.guarded(Threat.HOOKS) { verdict(Threat.HOOKS, emptyList()) }.state)
    }

    private fun integrity(
        hashes: Set<String> = emptySet(),
        names: List<String> = emptyList(),
        ownSignals: List<String> = emptyList(),
        read: () -> IntegrityCheck.Signers? = { error("must not read") },
    ) = IntegrityCheck.compare(ownSignals, "com.example.app", names, hashes, read, read).let { it.state to it.reasons }

    @Test
    fun `a wrong hash or no configuration is unknown and reads no certificate`() {
        assertEquals(CheckState.UNKNOWN to listOf("not_configured"), integrity())
        assertEquals(CheckState.UNKNOWN to listOf("bad_hash_configuration"), integrity(setOf("aa".repeat(20))))
        val own = listOf("app_file_in_data_folder")
        assertEquals(
            CheckState.DETECTED to own + "unread:bad_hash_configuration",
            integrity(setOf("aa".repeat(20)), ownSignals = own),
        )
        assertEquals(CheckState.DETECTED to listOf("package_name"), integrity(names = listOf("com.other")))
    }

    @Test
    fun `the certificate of the app is compared in both reads`() {
        val right = IntegrityCheck.Signers(listOf(hashA), mustAllMatch = false)
        assertEquals(CheckState.CLEAN to emptyList(), integrity(setOf(hashA)) { right })
        assertEquals(
            CheckState.DETECTED to listOf("signing_certificate", "app_file_certificate"),
            integrity(setOf(hashB)) { right },
        )
        assertEquals(
            CheckState.UNKNOWN to listOf("signing_certificate_unreadable", "app_file_certificate_unreadable"),
            integrity(setOf(hashA)) { null },
        )
    }

    @Test
    fun `a service that takes pictures of the screen is as risky as one that reads it`() {
        // The values of AccessibilityServiceInfo: 1 content, 8 keys, 32 gestures, 128 screenshot (Android 11).
        for (capability in listOf(1, 32, 128)) assertTrue(AccessibilityCheck.canUseScreen(capability, 34))
        assertFalse(AccessibilityCheck.canUseScreen(128, 29))
        assertFalse(AccessibilityCheck.canUseScreen(8, 34))
        assertTrue(AccessibilityCheck.canReadInput(capabilities = 8, eventTypes = 0))
        // 16 is the event of a changed text, 1 the event of a click.
        assertTrue(AccessibilityCheck.canReadInput(capabilities = 0, eventTypes = 16 or 1))
        assertFalse(AccessibilityCheck.canReadInput(capabilities = 0, eventTypes = 1))
    }

    private val hashA = "aa".repeat(32)
    private val hashB = "bb".repeat(32)

    private fun withoutAccepted(vararg accepted: AcceptedAppMessage, signers: Set<String> = setOf(hashA)) =
        AcceptedApps.remove(
            listOf("service:com.reader/.Service", "blocked_app:com.reader", "service:com.other/com.reader.Service"),
            accepted.toList(),
        ) { signers }

    @Test
    fun `an accepted app loses its reasons, an app with a similar service name keeps them`() {
        val other = listOf("service:com.other/com.reader.Service")

        assertEquals(other to emptyList(), withoutAccepted(AcceptedAppMessage("com.reader")))
        assertEquals(
            other to emptyList(),
            withoutAccepted(AcceptedAppMessage("com.reader", hashB), AcceptedAppMessage("com.reader", "AA:".repeat(32))),
        )
        assertEquals(3, withoutAccepted().first.size)
    }

    @Test
    fun `an app that only copies the accepted name keeps its reasons`() {
        val (signals, unreadable) = withoutAccepted(AcceptedAppMessage("com.reader", hashB))

        assertEquals(3, signals.size)
        assertTrue(unreadable.isEmpty())
    }

    @Test
    fun `an accepted app whose certificate cannot be compared is unknown, the other apps keep their reasons`() {
        val other = listOf("service:com.other/com.reader.Service")

        for (bad in listOf("", "aa", "zz".repeat(32))) {
            assertEquals(other to listOf("bad_hash_configuration"), withoutAccepted(AcceptedAppMessage("com.reader", bad)))
        }
        assertEquals(
            other to listOf("accepted_app_certificate_unreadable"),
            withoutAccepted(AcceptedAppMessage("com.reader", hashA), signers = emptySet()),
        )
    }

    @Test
    fun `a left over service of a removed accepted app stays reported, an app that can be hidden is unknown`() {
        val service = "service_not_listed:com.reader/.Service"
        fun remove(leftOver: Set<String>, hash: String? = hashA, signers: Set<String> = emptySet()) =
            AcceptedApps.remove(listOf(service), listOf(AcceptedAppMessage("com.reader", hash)), leftOver) { signers }

        assertEquals(listOf(service) to emptyList(), remove(setOf(service)))
        assertEquals(emptyList<String>() to listOf("accepted_app_certificate_unreadable"), remove(emptySet()))
        assertEquals(emptyList<String>() to listOf("bad_hash_configuration"), remove(setOf(service), hash = "aa"))
        assertEquals(emptyList<String>() to emptyList(), remove(setOf(service), hash = null))
        assertEquals(emptyList<String>() to emptyList(), remove(setOf(service), signers = setOf(hashA)))
    }

    @Test
    fun `the system shows all apps only before Android 11, to an old target or with the permission, in one profile`() {
        fun sees(sdk: Int, targetSdk: Int = 36, hasQueryPermission: Boolean = false, profiles: Int = 1) =
            seesAllApps(sdk, targetSdk, hasQueryPermission, profiles)

        assertTrue(sees(sdk = 29))
        assertFalse(sees(sdk = 30))
        assertTrue(sees(sdk = 30, targetSdk = 29))
        assertTrue(sees(sdk = 36, hasQueryPermission = true))
        assertFalse(sees(sdk = 29, profiles = 2))
        assertFalse(sees(sdk = 36, hasQueryPermission = true, profiles = 2))
    }

    @Test
    fun `a service that is only in the setting is reported, a listed or a safe one is not`() {
        fun notListed(setting: String?, listed: List<String> = emptyList(), safe: List<String> = emptyList()) =
            AccessibilityCheck.notListed(setting, listed) { safe }

        assertTrue(notListed(null).isEmpty())
        assertTrue(notListed("").isEmpty())
        assertTrue(notListed("com.a/com.a.Reader", listed = listOf("com.a/.Reader")).isEmpty())
        assertTrue(notListed("com.a/com.a.Reader", safe = listOf("com.a/.Reader")).isEmpty())
        assertEquals(
            listOf("service_not_listed:com.b/.Hidden", "service_not_listed:com.c/com.cc.Hidden"),
            notListed("com.a/.Reader:com.b/com.b.Hidden:com.c/com.cc.Hidden:broken", listed = listOf("com.a/.Reader")),
        )
    }

    /** Encodes one DER element. The content must be shorter than 128 bytes for a 1-byte length. */
    private fun der(tag: ByteArray, content: ByteArray): ByteArray {
        val length = if (content.size < 128) byteArrayOf(content.size.toByte())
        else byteArrayOf(0x82.toByte(), (content.size shr 8).toByte(), content.size.toByte())
        return tag + length + content
    }

    private fun der(tag: Int, content: ByteArray) = der(byteArrayOf(tag.toByte()), content)

    private val sequenceTag = 0x30
    private val octetStringTag = 0x04
    private val setTag = 0x31

    /** The boot key of [rootOfTrust], in the form of the configuration. */
    private val bootKey = "ab".repeat(32)

    /** Context tag 704, constructed: the root of trust entry of an authorization list. */
    private val rootOfTrustTag = byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x40)

    private fun rootOfTrust(isLocked: Boolean, bootState: Int, withBootHash: Boolean = true, bootHash: ByteArray = ByteArray(32)): ByteArray {
        val fields = der(octetStringTag, ByteArray(32) { 0xAB.toByte() }) +
            der(0x01, byteArrayOf(if (isLocked) 0xFF.toByte() else 0)) +
            der(0x0A, byteArrayOf(bootState.toByte())) +
            if (withBootHash) der(octetStringTag, bootHash) else ByteArray(0)
        return der(rootOfTrustTag, der(sequenceTag, fields))
    }

    /** A key description with its 8 fields, wrapped as a certificate extension value. */
    private fun attestationExtension(softwareEnforced: ByteArray, hardwareEnforced: ByteArray): ByteArray {
        val keyDescription = der(0x02, byteArrayOf(4)) + der(0x0A, byteArrayOf(1)) +
            der(0x02, byteArrayOf(41)) + der(0x0A, byteArrayOf(1)) +
            der(octetStringTag, ByteArray(16)) + der(octetStringTag, ByteArray(0)) +
            der(sequenceTag, softwareEnforced) + der(sequenceTag, hardwareEnforced)
        return der(octetStringTag, der(sequenceTag, keyDescription))
    }

    @Test
    fun `the boot state is read from the hardware list of an attestation`() {
        val purposeEntry = der(byteArrayOf(0xA1.toByte()), der(0x31, der(0x02, byteArrayOf(2))))
        val extension = attestationExtension(
            softwareEnforced = ByteArray(0),
            hardwareEnforced = purposeEntry + rootOfTrust(isLocked = false, bootState = 2),
        )

        val rootOfTrust = BootAttestation.parseRootOfTrust(extension)

        assertEquals(BootAttestation.RootOfTrust(isDeviceLocked = false, verifiedBootState = 2, verifiedBootKey = bootKey), rootOfTrust)
        assertEquals(
            listOf("attested_bootloader_unlocked", "attested_boot_unverified"),
            BootAttestation.signals(rootOfTrust!!),
        )
    }

    @Test
    fun `a locked and verified attestation has no signal, also with no boot hash`() {
        val extension = attestationExtension(
            softwareEnforced = ByteArray(0),
            hardwareEnforced = rootOfTrust(isLocked = true, bootState = 0, withBootHash = false),
        )

        val rootOfTrust = BootAttestation.parseRootOfTrust(extension)

        assertEquals(BootAttestation.RootOfTrust(isDeviceLocked = true, verifiedBootState = 0, verifiedBootKey = bootKey), rootOfTrust)
        assertTrue(BootAttestation.signals(rootOfTrust!!).isEmpty())
    }

    /** Context tag 709, constructed: the app that asked for the key. */
    private val applicationIdTag = byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x45)

    private fun applicationId(names: List<String>, digests: List<ByteArray>): ByteArray {
        val packages = names.fold(ByteArray(0)) { all, name ->
            all + der(sequenceTag, der(octetStringTag, name.toByteArray()) + der(0x02, byteArrayOf(1)))
        }
        val hashes = digests.fold(ByteArray(0)) { all, digest -> all + der(octetStringTag, digest) }
        return der(applicationIdTag, der(octetStringTag, der(sequenceTag, der(setTag, packages) + der(setTag, hashes))))
    }

    private fun attestedApp(names: List<String>, digests: List<ByteArray> = listOf(ByteArray(32) { 0xCD.toByte() })) =
        BootAttestation.parseApplicationId(attestationExtension(applicationId(names, digests), ByteArray(0)))

    @Test
    fun `the app of an attestation is read from the software list`() {
        val app = attestedApp(listOf("com.example.app", "com.example.other"))!!

        assertEquals(setOf("com.example.app", "com.example.other"), app.packageNames)
        assertEquals(setOf("cd".repeat(32)), app.certificateHashes)
        assertTrue(app.isComplete)
        assertFalse(attestedApp(List(20) { "com.example.application$it" })!!.isComplete)
    }

    @Test
    fun `an attestation with no app or with no certificate gives no answer`() {
        assertNull(BootAttestation.parseApplicationId(null))
        assertNull(BootAttestation.parseApplicationId(byteArrayOf(0x04, 0x7F, 0x30)))
        assertNull(BootAttestation.parseApplicationId(attestationExtension(ByteArray(0), ByteArray(0))))
        // The system gives this fixed name, and no certificate, to each app with its own user id.
        assertNull(attestedApp(listOf("AndroidSystem"), digests = emptyList()))
    }

    @Test
    fun `an attestation for another app or another certificate is a sign`() {
        val attested = attestedApp(listOf("com.example.app"))
        val attestedHash = "cd".repeat(32)
        fun signals(
            app: BootAttestation.ApplicationId? = attested,
            name: String = "com.example.app",
            expected: Set<String> = emptySet(),
            installed: List<String>? = listOf(attestedHash),
        ) = IntegrityCheck.attestationSignals(app, name, expected) { installed }

        assertEquals(listOf("attested_package_name"), signals(name = "com.example.copy"))
        assertEquals(listOf("attested_certificate"), signals(installed = listOf(hashA)))
        // After a key change the attestation has the oldest certificate, and the history of the app has it too.
        assertTrue(signals(installed = listOf(attestedHash, hashA), expected = setOf(hashA)).isEmpty())
        assertTrue(signals(installed = listOf(hashA), expected = setOf(attestedHash)).isEmpty())
        // No answer is no sign.
        assertTrue(signals(app = null, name = "com.example.copy").isEmpty())
        assertTrue(signals(installed = null, expected = setOf(hashA)).isEmpty())
        // Apps with one user id: the certificates are from the first app only, and it can have an older key.
        val shared = attestedApp(listOf("com.example.first", "com.example.app"))
        assertTrue(signals(app = shared, installed = listOf(hashA), expected = setOf(hashA)).isEmpty())
        assertEquals(listOf("attested_package_name"), signals(app = shared, name = "com.example.copy", installed = listOf(hashA)))
        // Many apps with one user id: the system leaves out the names that do not fit.
        val cut = attested!!.copy(isComplete = false)
        assertTrue(signals(app = cut, name = "com.example.copy").isEmpty())
    }

    @Test
    fun `the boot hash of the system values must be the one of the secure hardware`() {
        val hash = "0a".repeat(32)
        fun reasons(property: String, attested: String?, state: Int = 0) = BootloaderCheck.judge(
            BootloaderCheck.BootValues("green", "1", "locked", property),
            BootAttestation.RootOfTrust(isDeviceLocked = true, state, bootKey, attested),
            trustedKeys = emptySet(),
        ).reasons

        assertEquals(emptyList(), reasons(hash, hash))
        assertEquals(emptyList(), reasons(hash.uppercase(), hash))
        assertEquals(listOf("boot_hash_mismatch"), reasons("0b".repeat(32), hash))
        // No value, a hash of another kind, or a system that was not verified: there is nothing to compare.
        assertEquals(emptyList(), reasons("", hash))
        assertEquals(emptyList(), reasons(hash, null))
        assertEquals(emptyList(), reasons("0b".repeat(64), hash))
        assertFalse("boot_hash_mismatch" in reasons("0b".repeat(32), hash, state = 2))
    }

    @Test
    fun `the hash of no data is a sign, also with no attestation`() {
        val ofNothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        val result = BootloaderCheck.judge(
            BootloaderCheck.BootValues("green", "1", "locked", ofNothing), attested = null, trustedKeys = emptySet(),
        )
        assertEquals(listOf("boot_hash_of_nothing"), result.reasons)
    }

    @Test
    fun `the boot hash is read from an attestation, only zeros are no hash`() {
        fun parsed(hash: ByteArray) = BootAttestation.parseRootOfTrust(
            attestationExtension(ByteArray(0), rootOfTrust(isLocked = true, bootState = 0, bootHash = hash)),
        )?.verifiedBootHash

        assertEquals("0a".repeat(32), parsed(ByteArray(32) { 0x0A }))
        assertNull(parsed(ByteArray(32)))
    }

    private fun judgeBoot(
        property: String = "yellow",
        flashLocked: String = "1",
        isLocked: Boolean = true,
        bootState: Int = 1,
        hasAttestation: Boolean = true,
        trusted: Set<String> = setOf(bootKey),
    ) = BootloaderCheck.judge(
        BootloaderCheck.BootValues(property, flashLocked, deviceState = ""),
        if (hasAttestation) {
            BootAttestation.parseRootOfTrust(attestationExtension(ByteArray(0), rootOfTrust(isLocked, bootState)))!!
        } else {
            null
        },
        trusted,
    )

    @Test
    fun `a locked device with a trusted boot key is clean, with another key or no list it is detected`() {
        val both = listOf("verified_boot_yellow", "attested_boot_self_signed")

        assertEquals(CheckState.CLEAN, judgeBoot().state)
        assertEquals(both, judgeBoot(trusted = emptySet()).reasons)
        assertEquals(both, judgeBoot(trusted = setOf(hashA)).reasons)
    }

    @Test
    fun `an unlocked device with a trusted boot key stays detected`() {
        assertEquals(
            listOf("verified_boot_orange", "flash_unlocked", "attested_bootloader_unlocked", "attested_boot_unverified"),
            judgeBoot(property = "orange", flashLocked = "0", isLocked = false, bootState = 2).reasons,
        )
        assertEquals(
            listOf("verified_boot_yellow", "attested_bootloader_unlocked", "attested_boot_self_signed"),
            judgeBoot(isLocked = false).reasons,
        )
        // The key counts only when the attestation says "locked, with another key".
        assertEquals(listOf("verified_boot_yellow"), judgeBoot(bootState = 0).reasons)
        // Each source counts alone.
        assertEquals(listOf("flash_unlocked"), judgeBoot(flashLocked = "0").reasons)
        assertEquals(listOf("verified_boot_orange"), judgeBoot(property = "orange").reasons)
    }

    @Test
    fun `a boot key that cannot be compared is unknown, and hides no other sign`() {
        val badValue = judgeBoot(trusted = setOf("abc"))
        val noAttestation = judgeBoot(hasAttestation = false)

        assertEquals(CheckState.UNKNOWN, badValue.state)
        assertEquals(listOf("bad_hash_configuration"), badValue.reasons)
        assertEquals(CheckState.UNKNOWN, noAttestation.state)
        assertEquals(listOf("boot_key_unreadable"), noAttestation.reasons)
        assertEquals(CheckState.DETECTED, judgeBoot(flashLocked = "0", trusted = setOf("abc")).state)
        assertEquals(CheckState.DETECTED, judgeBoot(flashLocked = "0", hasAttestation = false).state)
        assertEquals(CheckState.CLEAN, judgeBoot(property = "green", bootState = 0, trusted = setOf("abc")).state)
        assertEquals(CheckState.CLEAN, judgeBoot(property = "green", hasAttestation = false).state)
    }

    @Test
    fun `a boot state that is not from secure hardware gives no answer`() {
        val softwareOnly = attestationExtension(
            softwareEnforced = rootOfTrust(isLocked = false, bootState = 2),
            hardwareEnforced = ByteArray(0),
        )

        assertNull(BootAttestation.parseRootOfTrust(softwareOnly))
        assertNull(BootAttestation.parseRootOfTrust(null))
        assertNull(BootAttestation.parseRootOfTrust(byteArrayOf(0x04, 0x7F, 0x30)))
    }

    @Test
    fun `a failed attestation is read again, after a wait when it was slow, an answer is kept`() {
        val locked = attestationExtension(
            softwareEnforced = applicationId(listOf("com.example.app"), listOf(ByteArray(32))),
            hardwareEnforced = rootOfTrust(isLocked = true, bootState = 0),
        )

        var time = 1_000L
        var reads = 0
        fun read(duration: Long, answer: () -> ByteArray?) = BootAttestation.read(now = { time }) {
            reads++
            time += duration
            answer()
        }

        assertNull(read(duration = 0) { null })
        assertNull(read(duration = 20_000) { throw ProviderException() })
        assertEquals(2, reads, "a failure that took no time is read again at once")

        time += 20_000 * 60 - 1
        assertNull(read(duration = 0) { locked })
        assertEquals(2, reads, "a slow failure is not repeated in the next scans")

        time += 1
        assertNull(read(duration = 28_800_000) { null })
        assertEquals(3, reads)

        time += 3_600_000
        assertEquals(true, read(duration = 0) { locked }?.isDeviceLocked, "a device that slept during a read waits one hour at most")
        assertEquals(true, read(duration = 0) { throw ProviderException() }?.isDeviceLocked)
        assertEquals(setOf("com.example.app"), BootAttestation.applicationId?.packageNames)
        assertEquals(4, reads)
    }

    @Test
    fun `a network with no details is unknown for the wifi check, no network is clean`() {
        fun state(hasNetwork: Boolean, isWifi: Boolean?, securityType: Int? = null) =
            NetworkCheck.classifyWifi(hasNetwork, isWifi) { securityType }.state

        assertEquals(CheckState.CLEAN, state(hasNetwork = false, isWifi = null))
        assertEquals(CheckState.UNKNOWN, state(hasNetwork = true, isWifi = null))
        assertEquals(CheckState.CLEAN, state(hasNetwork = true, isWifi = false))
        assertEquals(CheckState.UNKNOWN, state(hasNetwork = true, isWifi = true))
        assertEquals(CheckState.DETECTED, state(hasNetwork = true, isWifi = true, WifiInfo.SECURITY_TYPE_OPEN))
        assertEquals(CheckState.DETECTED, state(hasNetwork = true, isWifi = true, WifiInfo.SECURITY_TYPE_WEP))
        assertEquals(CheckState.CLEAN, state(hasNetwork = true, isWifi = true, WifiInfo.SECURITY_TYPE_PSK))
    }

    @Test
    fun `a memory map line is parsed with and without a path`() {
        val withPath = MemoryScan.parseMapping("7f8a1000-7f8a3000 r-xp 00000000 fd:05 1234   /memfd:jit-cache (deleted)")
        val anonymous = MemoryScan.parseMapping("7f8a3000-7f8a4000 r--p 00000000 00:00 0")

        assertEquals(MemoryScan.Mapping(0x7f8a1000, 0x7f8a3000, "r-xp", "/memfd:jit-cache (deleted)", file = "fd:05 1234"), withPath)
        assertEquals(MemoryScan.Mapping(0x7f8a3000, 0x7f8a4000, "r--p", "", file = "00:00 0"), anonymous)
        assertEquals(0x28b000L, MemoryScan.parseMapping("7000-8000 r-xp 0028b000 fe:20 49 /a/libart.so")?.offset)
        assertNull(MemoryScan.parseMapping("not a mapping"))
        assertNull(MemoryScan.parseMapping("ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]"))
    }

    @Test
    fun `only private read-only memory with no file on disk is scanned`() {
        fun mapping(permissions: String, path: String, size: Long = 4096) =
            MemoryScan.Mapping(0x1000, 0x1000 + size, permissions, path)

        assertTrue(MemoryScan.isCandidate(mapping("r--p", "")))
        assertTrue(MemoryScan.isCandidate(mapping("r-xp", "/memfd:jit-cache (deleted)")))
        assertFalse(MemoryScan.isCandidate(mapping("rw-p", "")))
        assertFalse(MemoryScan.isCandidate(mapping("r-xs", "/memfd:jit-cache (deleted)")))
        assertFalse(MemoryScan.isCandidate(mapping("---p", "")))
        assertFalse(MemoryScan.isCandidate(mapping("r-xp", "/data/app/~~a/com.example.app-b/lib/arm64/libapp.so")))
        assertFalse(MemoryScan.isCandidate(mapping("r--p", "[anon:dalvik-classes.dex extracted in memory]")))
        assertFalse(MemoryScan.isCandidate(mapping("r--p", "", size = 128L * 1024 * 1024)))
        val appFolder = "/data/app/~~a/com.example.app-b"
        assertTrue(MemoryScan.isCandidate(mapping("r--p", "$appFolder/base.apk"), appFolder))
        // The copy of a library on a device with 16 KB pages.
        assertTrue(MemoryScan.isCandidate(mapping("r-xp", "[anon:16k:pp-b/lib/arm64/libhelper.so]")))
        assertTrue(MemoryScan.isCandidate(mapping("r-xp", "[anon:/data/app/a/libhelper.so (compat loaded)]")))
        assertTrue(MemoryScan.isCandidate(mapping("r-xp", "$appFolder/lib/arm64/libhelper.so"), appFolder))
        assertFalse(MemoryScan.isCandidate(mapping("rw-p", "$appFolder/base.apk"), appFolder))
        assertFalse(MemoryScan.isCandidate(mapping("r--p", "/data/app/~~c/com.google.android.webview-d/base.apk"), appFolder))
    }

    @Test
    fun `a marker text is found at each position of a chunk, and not past its end`() {
        val marker = "agent-text".toByteArray()
        val data = ByteArray(64)

        marker.copyInto(data, 0)
        assertTrue(MemoryScan.containsAny(data, data.size, listOf(marker)))
        data.fill(0)
        marker.copyInto(data, data.size - marker.size)
        assertTrue(MemoryScan.containsAny(data, data.size, listOf(marker)))
        assertFalse(MemoryScan.containsAny(data, data.size - 1, listOf(marker)))
        assertFalse(MemoryScan.containsAny(ByteArray(4), 4, listOf(marker)))
    }

    @Test
    fun `the encoded markers decode to text`() {
        val key = 0x5A
        val encoded = "abc:1".map { it.code xor key }.toIntArray()

        assertEquals("abc:1", String(MemoryScan.decode(encoded)))
    }

    @Test
    fun `a mapping that does not fit does not stop the memory scan`() {
        val megabyte = 1024L * 1024
        fun line(start: Long, size: Long) = "%x-%x r--p 00000000 00:00 0".format(start, start + size)
        val small = 900 * megabyte
        // 60 MB fit, the next 60 MB do not, and 1 MB after them does.
        val map = listOf(line(100 * megabyte, 60 * megabyte), line(200 * megabyte, 60 * megabyte), line(small, megabyte))
        val reader = MemoryScan.Reader { address, buffer, offset, length ->
            if (address == small) "frida:rpc".toByteArray().copyInto(buffer, offset)
            length
        }

        assertEquals(MemoryScan.Outcome.FOUND, MemoryScan.scan(map, reader))
    }

    @Test
    fun `memory scan finds a marker through the reader and skips failed reads`() {
        val map = listOf("1000-2000 r--p 00000000 00:00 0")
        val marker = "frida:rpc".toByteArray()
        val withMarker = MemoryScan.Reader { _, buffer, offset, length ->
            marker.copyInto(buffer, offset + 5)
            length
        }
        assertEquals(MemoryScan.Outcome.FOUND, MemoryScan.scan(map, withMarker))
        assertEquals(MemoryScan.Outcome.NOT_FOUND, MemoryScan.scan(map, MemoryScan.Reader { _, _, _, length -> length }))
        assertEquals(MemoryScan.Outcome.NOT_FOUND, MemoryScan.scan(map, MemoryScan.Reader { _, _, _, _ -> -1 }))
        val appFile = listOf("1000-2000 r--p 00000000 fd:05 7 /data/app/~~a/com.example.app-b/base.apk")
        val appFolder = "/data/app/~~a/com.example.app-b"
        assertEquals(MemoryScan.Outcome.FOUND_IN_APP_FILE, MemoryScan.scan(appFile, withMarker, appFolder))
        assertEquals(MemoryScan.Outcome.FOUND, MemoryScan.scan(appFile + map, withMarker, appFolder))
        assertEquals(MemoryScan.Outcome.NOT_FOUND, MemoryScan.scan(appFile, withMarker))
    }

    @Test
    fun `memory scan reads a clean app file one time, and memory with no file in each scan`() {
        val folder = "/data/app/~~a/com.example.app-b"
        val file = "1000-2000 r--p 00000000 fd:05 7 $folder/base.apk"
        val unnamed = "5000-6000 r--p 00000000 00:00 0"
        val clean = mutableSetOf<MemoryScan.Mapping>()
        fun readStarts(map: List<String>, answer: (Int) -> Int = { it }): List<Long> = buildList {
            val reader = MemoryScan.Reader { address, _, _, length -> add(address); answer(length) }
            assertEquals(MemoryScan.Outcome.NOT_FOUND, MemoryScan.scan(map, reader, folder, clean))
        }

        assertEquals(listOf(0x5000L, 0x1000L), readStarts(listOf(file, unnamed)) { -1 })
        assertEquals(listOf(0x5000L, 0x1000L), readStarts(listOf(file, unnamed)), "a read that failed does not count")
        assertEquals(listOf(0x5000L), readStarts(listOf(file, unnamed)))
        assertEquals(listOf(0x1000L), readStarts(listOf(file.replace("fd:05 7", "fd:05 8"))), "another file")
        assertEquals(listOf(0x1000L), readStarts(listOf(file)), "the first file went away and came back")
    }

    private fun mount(line: String) = MountTraces.parse(line)!!

    @Test
    fun `a mount table line gives its source and its mount point`() {
        val mount = mount("36 35 253:5 /app /data/app rw,noatime shared:1 - f2fs /dev/block/dm-5 rw,lazytime")

        assertEquals(
            MountTraces.Mount(source = "/app", mountPoint = "/data/app", device = "/dev/block/dm-5", options = "rw,lazytime"),
            mount,
        )
        assertNull(MountTraces.parse("overlay /system overlay ro 0 0"))
        assertNull(MountTraces.parse(""))
    }

    @Test
    fun `an overlay of a root tool is found by its device name and by its module layer`() {
        val kernelSu = mount("77 30 0:45 / /system/etc ro,relatime - overlay KSU ro,lowerdir=/data/adb/modules/x/system/etc:/system/etc")
        val otherTool = mount("78 30 0:46 / /system/fonts ro - overlay overlay ro,lowerdir=/data/adb/modules/y/system/fonts:/system/fonts")
        val normal = mount("79 30 0:47 / /product/overlay ro - overlay overlay ro,lowerdir=/product/overlay")

        assertTrue(MountTraces.isRootToolMount(kernelSu))
        assertTrue(MountTraces.isModuleMount(kernelSu))
        assertFalse(MountTraces.isRootToolMount(otherTool))
        assertTrue(MountTraces.isModuleMount(otherTool))
        assertFalse(MountTraces.isRootToolMount(normal))
        assertFalse(MountTraces.isModuleMount(normal))
    }

    @Test
    fun `a library of a hook framework is found by its file name only`() {
        assertTrue(HookCheck.isFrameworkMapping("7f00-7f10 r-xp 0 00:00 0 /system/lib64/libzygisk.so"))
        assertTrue(HookCheck.isFrameworkMapping("7f00-7f10 r-xp 0 00:00 0 /data/adb/lspd/liblspd.so"))
        assertFalse(HookCheck.isFrameworkMapping("7f00-7f10 r-xp 0 00:00 0 /data/app/com.zygisk.fan/lib/arm64/libapp.so"))
        assertFalse(HookCheck.isFrameworkMapping("7f00-7f10 rw-p 0 00:00 0 [anon:libxposed]"))
    }

    @Test
    fun `a mount from the module folder of a root tool is found`() {
        val module = mount(
            "5021 131 253:5 /adb/modules/example/system/etc/hosts /system/etc/hosts ro,relatime - f2fs /dev/block/dm-5 rw",
        )
        val normal = mount("131 30 253:0 / /system ro,relatime shared:2 - ext4 /dev/block/dm-0 ro,seclabel")

        assertTrue(MountTraces.isModuleMount(module))
        assertFalse(MountTraces.isModuleMount(normal))
        // A folder of an app with the same words is not the module folder.
        assertFalse(
            MountTraces.isModuleMount(mount("9 8 253:5 /data/com.example/adb/modules /mnt/x rw - f2fs /dev/block/dm-5 rw")),
        )
    }

    @Test
    fun `a mount over the runtime compiler is found, the folder above it is normal`() {
        val replaced = mount(
            "5022 97 253:5 /adb/modules/example/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro - f2fs /dev/block/dm-5 rw",
        )
        val hiddenSource = mount("5023 97 7:64 /bin/dex2oat32 /apex/com.android.art/bin/dex2oat32 ro - ext4 /dev/block/loop8 ro")
        val system = mount("97 30 7:120 / /apex/com.android.art ro,nodev,noatime shared:40 - erofs /dev/block/loop15 ro")

        assertTrue(MountTraces.isRuntimeCompilerMount(replaced))
        assertTrue(MountTraces.isRuntimeCompilerMount(hiddenSource))
        // Android 10 has the compiler in another module.
        assertTrue(
            MountTraces.isRuntimeCompilerMount(
                mount("5024 97 7:64 /bin/dex2oat64 /apex/com.android.runtime/bin/dex2oat64 ro - ext4 /dev/block/loop8 ro"),
            ),
        )
        assertFalse(MountTraces.isRuntimeCompilerMount(system))
    }

    @Test
    fun `a key level that the system does not know is not software`() {
        // The values of KeyProperties: unknown, unknown but secure, software, trusted environment, StrongBox.
        assertEquals(listOf(null, true, false, true, true), listOf(-2, -1, 0, 1, 2).map(KeystoreCheck::isHardwareLevel))
    }

    @Test
    fun `a mount over the system services file is found, the framework folder is normal`() {
        val replaced = mount(
            "5024 131 253:5 /adb/modules/example/system/framework/services.jar /system/framework/services.jar ro - f2fs /dev/block/dm-5 rw",
        )
        val folder = mount("140 131 253:1 /framework /system/framework ro - ext4 /dev/block/dm-1 ro")

        assertTrue(MountTraces.isSystemServicesMount(replaced))
        assertFalse(MountTraces.isSystemServicesMount(folder))
    }

    @Test
    fun `a mount on or below a certificate folder is found`() {
        val folders = listOf("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts")

        for (folder in folders) {
            // Memory over the folder, the folder of another place, and one file in the folder.
            assertTrue(MountTraces.isCertificateMount(mount("5100 97 0:88 / $folder rw,relatime - tmpfs tmpfs rw,seclabel")))
            assertTrue(MountTraces.isCertificateMount(mount("5101 97 253:5 /local/tmp/ca $folder ro - f2fs /dev/block/dm-5 rw")))
            assertTrue(MountTraces.isCertificateMount(mount("5102 97 0:88 /1a2b3c4d.0 $folder/1a2b3c4d.0 ro - tmpfs tmpfs rw")))
        }
    }

    @Test
    fun `the normal mounts near the certificate folders are not found`() {
        val normal = listOf(
            // The module with the certificates, by its name and by its version.
            "97 30 7:120 / /apex/com.android.conscrypt ro,nodev,noatime shared:40 - ext4 /dev/block/loop15 ro",
            "98 30 7:120 / /apex/com.android.conscrypt@351010000 ro,nodev,noatime shared:41 - erofs /dev/block/dm-20 ro",
            "99 30 7:121 / /apex/com.android.conscryptx/cacerts ro - ext4 /dev/block/loop16 ro",
            // The system, the folders of a phone maker, and an overlay that `adb remount` makes.
            "100 30 253:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro,seclabel",
            "101 30 253:0 / /system ro,relatime shared:2 - ext4 /dev/block/dm-0 ro,seclabel",
            "102 30 0:45 / /system/etc ro,relatime - overlay overlay ro,lowerdir=/my_product/etc:/system/etc",
            "103 30 0:46 / /system/etc/security ro,relatime - overlay overlay ro,lowerdir=/system/etc/security",
            "104 30 0:47 / /system/etc/security/cacerts_google ro - overlay overlay ro",
            "105 30 253:4 /etc/security/cacerts /product/etc/security/cacerts ro - ext4 /dev/block/dm-4 ro",
            // The certificates of a user, of a second user and of a work profile.
            "106 30 253:5 /misc/user/0/cacerts-added /data/misc/user/0/cacerts-added rw - f2fs /dev/block/dm-5 rw",
            "107 30 253:5 /misc/user/10/cacerts-added /data/misc/user/10/cacerts-added rw - f2fs /dev/block/dm-5 rw",
            // The private storage of a second user.
            "108 30 0:60 /10/emulated /storage/emulated rw - fuse /dev/fuse rw,user_id=0",
        )

        assertEquals(emptyList(), normal.filter { MountTraces.isCertificateMount(mount(it)) })
    }

    @Suppress("unused")
    private class MethodSamples {
        external fun isMock(): Boolean

        external fun otherName(): Boolean

        fun getProvider(): String = "x"
    }

    @Test
    fun `only a native method with a guarded name is reported`() {
        val methods = MethodSamples::class.java.declaredMethods.asList()

        assertTrue(LocationSelfTest.hasNativeMethod(methods, setOf("isMock", "getProvider")))
        assertFalse(LocationSelfTest.hasNativeMethod(methods, setOf("getProvider")))
        assertFalse(LocationSelfTest.hasNativeMethod(methods, setOf("missing")))
    }

    @Test
    fun `a setting value of 0 is an answer only on a version that does not hide the value`() {
        assertEquals(true, DeveloperSettingsCheck.answer(value = 1, androidVersion = 34))
        assertEquals(true, DeveloperSettingsCheck.answer(value = 1, androidVersion = 37))
        assertEquals(false, DeveloperSettingsCheck.answer(value = 0, androidVersion = 36))
        assertNull(DeveloperSettingsCheck.answer(value = 0, androidVersion = 37))
        assertNull(DeveloperSettingsCheck.answer(value = null, androidVersion = 34))
        for (version in listOf(34, 37)) assertEquals(true, DeveloperSettingsCheck.answer(value = 2, version))
        assertEquals(false, DeveloperSettingsCheck.answer(value = -1, androidVersion = 34))
        assertEquals(true, DeveloperSettingsCheck.answer(value = -1, androidVersion = 34, isNegativeOn = true))
    }

    @Test
    fun `a class from the system or from the app is normal, a class from other code is not`() {
        val system = ClassLoader.getSystemClassLoader()
        val app = java.net.URLClassLoader(emptyArray(), system)
        val host = java.net.URLClassLoader(emptyArray(), system)

        assertFalse(MultiInstanceCheck.isFromOtherCode(app, app))
        assertFalse(MultiInstanceCheck.isFromOtherCode(system, app))
        assertFalse(MultiInstanceCheck.isFromOtherCode(null, app))
        assertTrue(MultiInstanceCheck.isFromOtherCode(host, app))
    }

    @Test
    fun `a variable of a cloning host is found by its exact name`() {
        assertTrue(MultiInstanceCheck.hasHostVariable(setOf("PATH", "V_SO_PATH")))
        assertFalse(MultiInstanceCheck.hasHostVariable(setOf("PATH", "ANDROID_ROOT", "V_OTHER")))
    }

    @Test
    fun `one property of a cloud phone is enough`() {
        val signals = EmulatorCheck.propertySignals { key -> if (key == "ro.boot.redroid_net_ndns") "1" else "" }

        assertEquals(setOf("cloud_phone_property:ro.boot.redroid_net_ndns"), signals.keys)
        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `one signer matches by its history, several signers must all match`() {
        val expected = setOf("aa", "bb")
        fun signers(vararg hashes: String, all: Boolean) = IntegrityCheck.Signers(hashes.toList(), mustAllMatch = all)

        assertTrue(IntegrityCheck.isExpected(signers("old", "aa", all = false), expected))
        assertFalse(IntegrityCheck.isExpected(signers("old", "new", all = false), expected))
        assertTrue(IntegrityCheck.isExpected(signers("aa", "bb", all = true), expected))
        assertFalse(IntegrityCheck.isExpected(signers("aa", "other", all = true), expected))
        assertFalse(IntegrityCheck.isExpected(signers(all = true), expected))
    }

    @Test
    fun `the app file is a sign only when it is inside the folder of the app`() {
        val data = "/data/user/0/com.example.app"

        // A tool that makes a changed copy keeps the original file here.
        assertTrue(IntegrityCheck.isInsideFolder("$data/cache/lspatch/origin/1234.apk", data))
        assertTrue(IntegrityCheck.isInsideFolder("$data/files/base.apk", data))
        // The install folders of Android 7, of Android 8 and of Android 11.
        assertFalse(IntegrityCheck.isInsideFolder("/data/app/com.example.app-1/base.apk", data))
        assertFalse(IntegrityCheck.isInsideFolder("/data/app/com.example.app-Ab_1-cD==/base.apk", data))
        assertFalse(IntegrityCheck.isInsideFolder("/data/app/~~xY==/com.example.app-zW==/base.apk", data))
        // A memory card, a system app, and a folder with the same start.
        assertFalse(IntegrityCheck.isInsideFolder("/mnt/expand/1a2b/app/~~xY==/com.example.app-zW==/base.apk", data))
        assertFalse(IntegrityCheck.isInsideFolder("/system/app/Example/Example.apk", data))
        assertFalse(IntegrityCheck.isInsideFolder("/data/user/0/com.example.application/base.apk", data))
        // No path and no folder give no sign.
        assertFalse(IntegrityCheck.isInsideFolder(null, data))
        assertFalse(IntegrityCheck.isInsideFolder("$data/files/base.apk", null))
        assertFalse(IntegrityCheck.isInsideFolder("$data/files/base.apk", ""))
    }

    private fun installFacts(
        initiating: String? = null,
        ofRecord: String? = initiating,
        packageSource: Int? = null,
        knowsInitiator: Boolean = true,
    ) = InstallSourceReader.Facts(initiating, ofRecord, packageSource, knowsInitiator = knowsInitiator)

    @Test
    fun `an install with adb is a development install`() {
        val source = InstallSourceReader.classify(
            installFacts("com.android.shell", ofRecord = null, packageSource = PackageInstaller.PACKAGE_SOURCE_OTHER),
        )

        assertEquals(InstallSourceKind.DEVELOPMENT, source.kind)
        assertEquals("com.android.shell", source.installer)
        assertEquals(listOf("package_source:other"), source.signals)
    }

    @Test
    fun `a store name that a tool wrote does not hide the real installer`() {
        val source = InstallSourceReader.classify(installFacts("com.android.shell", ofRecord = "com.android.vending"))

        assertEquals(InstallSourceKind.DEVELOPMENT, source.kind)
        assertEquals(listOf("installer_of_record:com.android.vending"), source.signals)
    }

    @Test
    fun `google play is found on each android version`() {
        val current = InstallSourceReader.classify(
            installFacts("com.android.vending", packageSource = PackageInstaller.PACKAGE_SOURCE_STORE),
        )
        val beforeAndroid11 = InstallSourceReader.classify(
            installFacts(ofRecord = "com.android.vending", knowsInitiator = false),
        )

        assertEquals(InstallSourceKind.GOOGLE_PLAY, current.kind)
        assertEquals(listOf("package_source:store"), current.signals)
        assertEquals(InstallSourceKind.GOOGLE_PLAY, beforeAndroid11.kind)
        assertEquals(listOf("installer_of_record_only"), beforeAndroid11.signals)
    }

    @Test
    fun `no installer name is a tool install since android 11, and unknown before`() {
        val current = InstallSourceReader.classify(installFacts())
        val beforeAndroid11 = InstallSourceReader.classify(installFacts(knowsInitiator = false))
        val systemApp = InstallSourceReader.classify(installFacts(), isSystemApp = true)

        assertEquals(InstallSourceKind.DEVELOPMENT, current.kind)
        assertNull(current.installer)
        assertEquals(listOf("no_installer"), current.signals)
        assertEquals(InstallSourceKind.UNKNOWN, beforeAndroid11.kind)
        assertEquals(InstallSourceKind.UNKNOWN, systemApp.kind)
    }

    @Test
    fun `a store name that the system does not confirm is no store`() {
        val source = InstallSourceReader.classify(installFacts(initiating = null, ofRecord = "com.android.vending"))

        assertEquals(InstallSourceKind.UNKNOWN, source.kind)
        assertEquals("com.android.vending", source.installer)
        assertEquals(listOf("installer_of_record_only"), source.signals)
    }

    @Test
    fun `unofficial store reports a written store name since android 11 only`() {
        val written = InstallSourceCheck.decide(installFacts(initiating = null, ofRecord = "com.android.vending"), emptyList())
        val beforeAndroid11 = InstallSourceCheck.decide(
            installFacts(ofRecord = "com.android.vending", knowsInitiator = false),
            emptyList(),
        )
        val play = InstallSourceCheck.decide(installFacts("com.android.vending"), emptyList())

        assertEquals(CheckState.DETECTED, written.state)
        assertEquals(listOf("installer_of_record_only"), written.reasons)
        assertEquals(CheckState.CLEAN, beforeAndroid11.state)
        assertEquals(CheckState.CLEAN, play.state)
    }

    @Test
    fun `a package file is found by the system installer or by the declared source`() {
        val systemScreen = InstallSourceReader.classify(installFacts("com.google.android.packageinstaller"))
        val declared = InstallSourceReader.classify(
            installFacts("com.example.files", packageSource = PackageInstaller.PACKAGE_SOURCE_DOWNLOADED_FILE),
        )

        assertEquals(InstallSourceKind.PACKAGE_FILE, systemScreen.kind)
        assertEquals(InstallSourceKind.PACKAGE_FILE, declared.kind)
        assertEquals(listOf("package_source:downloaded_file"), declared.signals)
    }

    @Test
    fun `a store that is not google play is found by its name or by the declared source`() {
        val known = InstallSourceReader.classify(installFacts("com.huawei.appmarket"))
        val declared = InstallSourceReader.classify(
            installFacts("com.example.store", packageSource = PackageInstaller.PACKAGE_SOURCE_STORE),
        )

        assertEquals(InstallSourceKind.OTHER_STORE, known.kind)
        assertEquals(InstallSourceKind.OTHER_STORE, declared.kind)
    }

    @Test
    fun `an installer app that declares nothing is not a store`() {
        val source = InstallSourceReader.classify(
            installFacts("com.example.tester", packageSource = PackageInstaller.PACKAGE_SOURCE_UNSPECIFIED),
        )

        assertEquals(InstallSourceKind.OTHER_INSTALLER, source.kind)
        assertEquals("com.example.tester", source.installer)
    }

    @Test
    fun `the device id is the value of the system, with no signal since android 8`() {
        val id = DeviceIdReader.classify("a1b2c3d4e5f60718", sdk = 34)

        assertEquals(DeviceIdKind.ANDROID_ID, id.kind)
        assertEquals("a1b2c3d4e5f60718", id.value)
        assertTrue(id.signals.isEmpty())
    }

    @Test
    fun `before android 8 the device id has the signal that all apps share it`() {
        assertEquals(listOf("shared_by_all_apps"), DeviceIdReader.classify("a1b2c3d4e5f60718", sdk = 25).signals)
    }

    @Test
    fun `a missing value of the system gives no device id`() {
        for (missing in listOf(null, "", "  ")) {
            val id = DeviceIdReader.classify(missing, sdk = 34)

            assertEquals(DeviceIdKind.UNKNOWN, id.kind)
            assertNull(id.value)
            assertEquals(listOf("android_id_unavailable"), id.signals)
        }
    }

    @Test
    fun `an identifier from the app is not used, and a different one has a signal`() {
        val same = DeviceIdReader.classify("a1b2c3d4e5f60718", sdk = 34, existingId = "a1b2c3d4e5f60718")
        val other = DeviceIdReader.classify("a1b2c3d4e5f60718", sdk = 34, existingId = "old-id-of-the-app")

        assertTrue(same.signals.isEmpty())
        assertEquals("a1b2c3d4e5f60718", other.value)
        assertEquals(listOf("existing_id_differs"), other.signals)
    }

    private fun binding(
        hasKey: () -> Boolean,
        keyHash: () -> String? = { null },
        useOtherKey: () -> Unit = {},
    ) = KeystoreCheck.compareWithMarker("aa", hasKey, keyHash, useOtherKey)

    @Test
    fun `an error of the keystore is not a missing device key`() {
        val loadFails = binding(hasKey = { throw UnrecoverableKeyException() })
        val hashFails = binding(hasKey = { true })

        for (result in listOf(loadFails, hashFails)) {
            assertEquals(CheckState.UNKNOWN, result.state)
            assertEquals(listOf("device_key_unavailable"), result.reasons)
        }
    }

    @Test
    fun `before android 12 an error that looks like a missing device key gives no threat`() {
        val keystoreFails = binding(hasKey = { false }, useOtherKey = { throw ProviderException() })
        // The keystore works again only after the use of the other key: the read before it proves nothing.
        var works = false
        val shortError = binding(hasKey = { works }, keyHash = { "aa" }, useOtherKey = { works = true })

        assertEquals(CheckState.UNKNOWN, keystoreFails.state)
        assertEquals(CheckState.CLEAN, shortError.state)
    }

    @Test
    fun `a device key that is absent or different is a sign, the recorded key is not`() {
        assertEquals(listOf("device_key_missing"), binding(hasKey = { false }).reasons)
        assertEquals(listOf("device_key_changed"), binding(hasKey = { true }, keyHash = { "bb" }).reasons)
        assertEquals(CheckState.CLEAN, binding(hasKey = { true }, keyHash = { "aa" }).state)
    }

    @Test
    fun `a device that cannot have a screen lock is not supported, since android 10`() {
        fun state(secure: Boolean, feature: Boolean, sdk: Int) = ScreenLockCheck.classify(secure, feature, sdk).state

        assertEquals(CheckState.NOT_SUPPORTED, state(secure = false, feature = false, sdk = 29))
        assertEquals(CheckState.CLEAN, state(secure = true, feature = false, sdk = 29))
        assertEquals(CheckState.DETECTED, state(secure = false, feature = true, sdk = 29))
        assertEquals(CheckState.DETECTED, state(secure = false, feature = false, sdk = 28))
        assertEquals(CheckState.CLEAN, state(secure = true, feature = false, sdk = 28))
    }

    @Test
    fun `an empty certificate list is no answer, not a wrong certificate`() {
        assertNull(IntegrityCheck.signersOf(emptyList(), mustAllMatch = true))
        assertNull(IntegrityCheck.signersOf(emptyList(), mustAllMatch = false))
        assertEquals(listOf("aa"), IntegrityCheck.signersOf(listOf("aa"), mustAllMatch = false)?.hashes)
    }

    @Test
    @Suppress("DEPRECATION")
    fun `the certificates are read with both flags since android 9`() {
        val bothFlags = PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES

        assertEquals(PackageManager.GET_SIGNATURES, IntegrityCheck.signerReadFlags(sdk = 27))
        assertEquals(bothFlags, IntegrityCheck.signerReadFlags(sdk = 28))
        assertEquals(bothFlags, IntegrityCheck.signerReadFlags(sdk = 33))
    }
}
