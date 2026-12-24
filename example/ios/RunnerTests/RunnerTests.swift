import UIKit
import CoreLocation
import Flutter
import LocalAuthentication
import MachO
import ObjectiveC
import Testing

@testable import runtime_guard

/// The tests change a method of the location class, so they run one by one.
@Suite(.serialized) struct LocationSelfTestTests {
  @Test func aCleanLocationClassPasses() {
    #expect(!LocationSelfTest.hasChangedValues())
    #expect(!LocationSelfTest.isLocationClassHooked())
  }

  @Test func aReplacedCoordinateMethodIsFound() throws {
    let selector = #selector(getter: CLLocation.coordinate)
    let method = try #require(class_getInstanceMethod(CLLocation.self, selector))
    let original = method_getImplementation(method)
    let falsePosition: @convention(block) (AnyObject) -> CLLocationCoordinate2D = { _ in
      CLLocationCoordinate2D(latitude: 1, longitude: 2)
    }
    method_setImplementation(method, imp_implementationWithBlock(falsePosition))
    defer { method_setImplementation(method, original) }

    #expect(LocationSelfTest.hasChangedValues())
    #expect(LocationSelfTest.isReplaced(CLLocation.self, selector))
    #expect(LocationSelfTest.isLocationClassHooked())
  }

  @Test func onlyASystemLibraryIsAnOwnerOfTheMethods() {
    #expect(LocationSelfTest.isSystemLibrary("/System/Library/Frameworks/CoreLocation.framework/CoreLocation"))
    #expect(!LocationSelfTest.isSystemLibrary("/var/jb/usr/lib/TweakInject/Position.dylib"))
    #expect(!LocationSelfTest.isSystemLibrary("/private/var/containers/Bundle/Application/1/Runner.app/Frameworks/Added.dylib"))
    #expect(!LocationSelfTest.isSystemLibrary("/usr/lib/libobjc-trampolines.dylib"))
  }
}

struct LocationCheckTests {
  private func location(accuracy: Double, altitude: Double, vertical: Double, course: Double, speed: Double) -> CLLocation {
    CLLocation(
      coordinate: CLLocationCoordinate2D(latitude: 33.89, longitude: 35.5), altitude: altitude,
      horizontalAccuracy: accuracy, verticalAccuracy: vertical, course: course, speed: speed, timestamp: Date())
  }

  @Test func theFixedValuesOfASimulatedLocationAreFound() {
    #expect(LocationCheck.hasSimulatedValues(location(accuracy: 5, altitude: 0, vertical: -1, course: -1, speed: -1)))
  }

  private func signals(isSimulated: Bool, isFromAccessory: Bool, isAccessoryThreat: Bool = true) -> [String] {
    LocationCheck.sourceSignals(
      CLLocationSourceInformation(softwareSimulationState: isSimulated, andExternalAccessoryState: isFromAccessory),
      isAccessoryThreat: isAccessoryThreat)
  }

  @Test func theTwoSourceMarksAreReportedApart() {
    #expect(signals(isSimulated: true, isFromAccessory: false) == ["simulated_location"])
    #expect(signals(isSimulated: false, isFromAccessory: true) == ["accessory_location"])
    #expect(signals(isSimulated: true, isFromAccessory: true) == ["simulated_location", "accessory_location"])
    #expect(signals(isSimulated: false, isFromAccessory: false).isEmpty)
  }

  @Test func anAccessoryLocationIsNoSignalUnlessTheAppAsksForIt() {
    #expect(signals(isSimulated: false, isFromAccessory: true, isAccessoryThreat: false).isEmpty)
    #expect(signals(isSimulated: true, isFromAccessory: true, isAccessoryThreat: false) == ["simulated_location"])
  }

  @Test func aLocationWithRealValuesIsNormal() {
    #expect(!LocationCheck.hasSimulatedValues(location(accuracy: 5, altitude: 61.2, vertical: 3, course: 120, speed: 1.4)))
    #expect(!LocationCheck.hasSimulatedValues(location(accuracy: 12, altitude: 0, vertical: -1, course: -1, speed: -1)))
  }
}

struct DeveloperImageCheckTests {
  @Test func aFolderOfTheImageIsASignal() {
    let found = DeveloperImageCheck.verdict([.absent, .present, .unreadable])

    #expect(found.state == .detected)
    #expect(found.reasons == ["developer_image_mounted"])
  }

  @Test func aFolderThatTheSystemHidesGivesNoCleanResult() {
    let hidden = DeveloperImageCheck.verdict([.absent, .unreadable])

    #expect(hidden.state == .unknown)
    #expect(hidden.reasons == ["developer_image_unreadable"])
  }

  @Test func noFolderOfTheImageIsClean() {
    #expect(DeveloperImageCheck.verdict([.absent, .absent]).state == .clean)
  }

  @Test func aPathIsPresentOrAbsent() {
    #expect(DeveloperImageCheck.pathState(NSTemporaryDirectory()) == .present)
    #expect(DeveloperImageCheck.pathState("/no_such_folder/usr") == .absent)
  }
}

struct InstallSourceTests {
  @Test func aProvisioningProfileMakesTheResultDetected() {
    let clean = result(.unofficialStore, .clean)
    let unknown = result(.unofficialStore, .unknown, ["needs_ios_17_4"])
    let other = result(.unofficialStore, .detected, ["other_distribution"])

    #expect(InstallSourceCheck.withProfileSignal(clean, hasProfile: false) == clean)
    #expect(InstallSourceCheck.withProfileSignal(unknown, hasProfile: false) == unknown)
    #expect(InstallSourceCheck.withProfileSignal(clean, hasProfile: true).reasons == ["provisioning_profile"])
    #expect(InstallSourceCheck.withProfileSignal(unknown, hasProfile: true).state == .detected)
    #expect(
      InstallSourceCheck.withProfileSignal(other, hasProfile: true).reasons
        == ["provisioning_profile", "other_distribution"])
  }

  @Test func onAMacTheProfileAndTheReceiptGiveTheResult() {
    #expect(
      InstallSourceCheck.onMac(hasProfile: false, receiptName: "sandboxReceipt")
        == result(.unofficialStore, .clean, ["ios_app_on_mac", "testflight"]))
    #expect(
      InstallSourceCheck.onMac(hasProfile: false, receiptName: "receipt")
        == result(.unofficialStore, .clean, ["ios_app_on_mac", "app_store"]))
    #expect(
      InstallSourceCheck.onMac(hasProfile: false, receiptName: nil)
        == result(.unofficialStore, .unknown, ["ios_app_on_mac", "no_store_receipt"]))
    #expect(
      InstallSourceCheck.onMac(hasProfile: true, receiptName: "sandboxReceipt")
        == result(.unofficialStore, .detected, ["ios_app_on_mac", "provisioning_profile"]))
  }

  @Test func theCheckKeepsItsReasonsForEachAnswerOfTheSystem() {
    func answer(_ distributor: Distributor) -> CheckResultMessage {
      InstallSourceCheck.fromDistributor(distributor, allowedMarketplaces: ["allowed.market"])
    }
    #expect(answer(.appStore) == result(.unofficialStore, .clean, ["app_store"]))
    #expect(answer(.testFlight) == result(.unofficialStore, .clean, ["testflight"]))
    #expect(answer(.marketplace("allowed.market")) == result(.unofficialStore, .clean))
    #expect(answer(.marketplace("other.market")) == result(.unofficialStore, .detected, ["marketplace:other.market"]))
    #expect(answer(.web) == result(.unofficialStore, .detected, ["web_or_new_distribution"]))
    #expect(answer(.other) == result(.unofficialStore, .detected, ["other_distribution"]))
    #expect(answer(.noAnswer) == result(.unofficialStore, .unknown, ["no_answer"]))
    #expect(answer(.notAvailable) == result(.unofficialStore, .unknown, ["needs_ios_17_4"]))
  }
}

struct InstallSourceReaderTests {
  private func source(
    _ kind: InstallSourceKind, _ signals: [String] = [], installer: String? = nil
  ) -> InstallSourceMessage {
    InstallSourceMessage(kind: kind, installer: installer, signals: signals)
  }

  private func profileFile(_ content: String) -> Data {
    let list =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\(content)</dict></plist>"
    return Data([0x30, 0x82, 0x01]) + Data(list.utf8) + Data([0xA0, 0x82])
  }

  @Test func theProfileContentTellsTheBuildKind() {
    let development = profileFile(
      "<key>Entitlements</key><dict><key>get-task-allow</key><true/></dict>"
        + "<key>ProvisionedDevices</key><array><string>device</string></array>")
    let adHoc = profileFile(
      "<key>Entitlements</key><dict><key>get-task-allow</key><false/></dict>"
        + "<key>ProvisionedDevices</key><array><string>device</string></array>")
    let enterprise = profileFile("<key>ProvisionsAllDevices</key><true/>")

    #expect(
      InstallSourceReader.profile(from: development)
        == InstallSourceReader.Profile(allowsDebugger: true, hasDeviceList: true))
    #expect(InstallSourceReader.profile(from: adHoc) == InstallSourceReader.Profile(hasDeviceList: true))
    #expect(InstallSourceReader.profile(from: enterprise) == InstallSourceReader.Profile(provisionsAllDevices: true))
    #expect(InstallSourceReader.profile(from: Data([0x30, 0x82])) == nil)
  }

  @Test func aProfileGivesDevelopmentAdHocOrEnterprise() {
    typealias Profile = InstallSourceReader.Profile
    #expect(
      InstallSourceReader.fromProfile(Profile(allowsDebugger: true, hasDeviceList: true))
        == source(.development, ["provisioning_profile"]))
    #expect(InstallSourceReader.fromProfile(Profile(hasDeviceList: true)) == source(.adHoc, ["provisioning_profile"]))
    #expect(
      InstallSourceReader.fromProfile(Profile(provisionsAllDevices: true))
        == source(.enterprise, ["provisioning_profile"]))
    #expect(InstallSourceReader.fromProfile(Profile()) == source(.unknown, ["provisioning_profile"]))
    #expect(InstallSourceReader.fromProfile(nil) == source(.unknown, ["provisioning_profile", "profile_not_read"]))
  }

  @Test func theReceiptNameTellsTestFlightFromTheStore() {
    typealias Receipt = InstallSourceReader.Receipt
    #expect(
      InstallSourceReader.fromReceipt(Receipt(name: "sandboxReceipt", fileExists: true))
        == source(.testFlight, ["receipt_name"]))
    #expect(
      InstallSourceReader.fromReceipt(Receipt(name: "sandboxReceipt", fileExists: false))
        == source(.testFlight, ["receipt_name", "receipt_file_missing"]))
    #expect(InstallSourceReader.fromReceipt(Receipt(name: "receipt", fileExists: true)) == source(.appStore, ["receipt_name"]))
    #expect(InstallSourceReader.fromReceipt(nil) == source(.unknown, ["no_store_receipt"]))
  }

  @Test func theAnswerOfTheSystemComesBeforeTheReceipt() {
    let testReceipt = InstallSourceReader.Receipt(name: "sandboxReceipt", fileExists: true)
    func read(_ distributor: Distributor) -> InstallSourceMessage {
      InstallSourceReader.fromDistributor(distributor, receipt: testReceipt)
    }
    #expect(read(.appStore) == source(.appStore))
    #expect(read(.testFlight) == source(.testFlight))
    #expect(read(.marketplace("some.market")) == source(.marketplace, installer: "some.market"))
    #expect(read(.web) == source(.web))
    #expect(read(.other) == source(.unknown, ["other_distribution"]))
    #expect(read(.notAvailable) == source(.testFlight, ["receipt_name"]))
    #expect(read(.failed) == source(.testFlight, ["distributor_error", "receipt_name"]))
    #expect(read(.noAnswer) == source(.testFlight, ["no_answer", "receipt_name"]))
  }
}

struct DeviceIdReaderTests {
  private func resolve(
    _ stored: DeviceOnlyKeychainItem.ReadResult, existingId: String? = nil, canWrite: Bool = true
  ) -> (answer: DeviceIdMessage, written: [String]) {
    var written: [String] = []
    let answer = DeviceIdReader.resolve(
      stored: stored, existingId: existingId, makeIdentifier: { "new-id" },
      write: {
        written.append($0)
        return canWrite
      })
    return (answer, written)
  }

  private func identifier(_ value: String, _ signals: [String] = []) -> DeviceIdMessage {
    DeviceIdMessage(kind: .keychain, value: value, signals: signals)
  }

  private func noIdentifier(_ signal: String) -> DeviceIdMessage {
    DeviceIdMessage(kind: .unknown, value: nil, signals: [signal])
  }

  @Test func theFirstCallMakesAndStoresAnIdentifier() {
    let first = resolve(.missing)
    #expect(first.answer == identifier("new-id", ["new_identifier"]))
    #expect(first.written == ["new-id"])
  }

  @Test func aLaterCallReturnsTheStoredIdentifierAndWritesNothing() {
    let later = resolve(.value("stored-id", accessGroup: nil))
    #expect(later.answer == identifier("stored-id"))
    #expect(later.written.isEmpty)
  }

  @Test func theIdentifierOfTheAppIsStoredWhenThePackageHasNone() {
    let taken = resolve(.missing, existingId: " old-id ")
    #expect(taken.answer == identifier("old-id", ["existing_id_stored"]))
    #expect(taken.written == ["old-id"])
  }

  @Test func theStoredIdentifierWinsOverADifferentOneOfTheApp() {
    let same = resolve(.value("stored-id", accessGroup: nil), existingId: "stored-id")
    let other = resolve(.value("stored-id", accessGroup: nil), existingId: "old-id")
    #expect(same.answer == identifier("stored-id"))
    #expect(other.answer == identifier("stored-id", ["existing_id_differs"]))
    #expect(other.written.isEmpty)
  }

  @Test func anEmptyOrTooLongIdentifierOfTheAppIsRejected() {
    let tooLong = String(repeating: "a", count: DeviceIdReader.maximumLength + 1)
    for bad in ["", "   ", tooLong] {
      #expect(
        resolve(.missing, existingId: bad).answer
          == identifier("new-id", ["existing_id_rejected", "new_identifier"]))
    }
  }

  @Test func aKeychainThatGivesNoAnswerGivesNoIdentifier() {
    let locked = resolve(.unavailable, existingId: "old-id")
    #expect(locked.answer == noIdentifier("keychain_unavailable"))
    #expect(locked.written.isEmpty)
  }

  @Test func anIdentifierThatIsNotStoredIsNotAnAnswer() {
    #expect(resolve(.missing, canWrite: false).answer == noIdentifier("identifier_not_stored"))
  }
}

struct JailbreakLibraryTests {
  @Test func theLoaderLibrariesOfCurrentJailbreaksAreFoundByName() {
    #expect(HookCheck.hasInstrumentationName("/var/jb/usr/lib/systemhook.dylib"))
    #expect(HookCheck.hasInstrumentationName("/var/containers/Bundle/Application/x/roothideinit.dylib"))
    #expect(!HookCheck.hasInstrumentationName("/System/Library/Frameworks/UIKit.framework/UIKit"))
  }

  @Test(arguments: [
    "FridaGadget.dylib", "frida-agent.dylib", "libfrida-gadget.dylib", "MobileSubstrate.dylib", "CydiaSubstrate",
    "libsubstrate.dylib", "SubstrateLoader.dylib", "libsubstitute.dylib", "substitute-inserter.dylib",
    "libellekit.dylib", "ElleKit", "libhooker.dylib", "SSLKillSwitch2.dylib", "TweakInject.dylib",
    "ABypass.dylib", "!ABypass2.dylib", "HideJB.dylib", "FlyJB.dylib",
  ])
  func theLibraryOfAToolIsFound(name: String) {
    #expect(HookCheck.hasInstrumentationName("/usr/lib/\(name)"))
  }

  @Test(arguments: ["Friday", "DataBypass", "SubstrateSdk", "SubstituteTeacher", "GazelleKit", "SystemHooks"])
  func aNormalLibraryWithASimilarNameIsNotFound(name: String) {
    #expect(!HookCheck.hasInstrumentationName("/App.app/Frameworks/\(name).framework/\(name)"))
  }
}

/// The tests change a method of the system, so they run one by one.
@Suite(.serialized) struct SecuritySelfTestTests {
  /// A simulator has its system libraries below a longer path.
  private func replaced() -> [String] {
    SecuritySelfTest.replacedFunctions { $0.contains("/usr/lib/") || $0.contains("/System/Library/") }
  }

  @Test func theFunctionsOfTheSystemAreInSystemLibraries() {
    #expect(replaced().isEmpty)
  }

  @Test func aReplacedMethodIsFound() throws {
    let selector = #selector(LAContext.canEvaluatePolicy(_:error:))
    let method = try #require(class_getInstanceMethod(LAContext.self, selector))
    let original = method_getImplementation(method)
    let alwaysYes: @convention(block) (AnyObject, Int, UnsafeRawPointer?) -> Bool = { _, _, _ in true }
    method_setImplementation(method, imp_implementationWithBlock(alwaysYes))
    defer { method_setImplementation(method, original) }

    #expect(replaced() == ["canEvaluatePolicy"])
  }

  @Test func onlyALibraryOfTheSystemCacheIsAnOwner() {
    func isSystemCode(_ path: String, isInCache: Bool = true) -> Bool {
      SecuritySelfTest.isSystemCode(path) { _ in isInCache }
    }
    #expect(isSystemCode("/usr/lib/system/libsystem_kernel.dylib"))
    #expect(isSystemCode("/System/Library/Frameworks/Security.framework/Security"))
    #expect(!isSystemCode("/var/jb/usr/lib/TweakInject/Added.dylib"))
    #expect(!isSystemCode("/private/var/containers/Bundle/Application/1/Runner.app/Frameworks/Added.framework/Added"))
    // A host app gives its own library a false path of the system.
    #expect(!isSystemCode("/usr/lib/0x104c8c000.dylib", isInCache: false))
    // Libraries of a system update can be outside the cache.
    #expect(isSystemCode("/private/preboot/Cryptexes/OS/usr/lib/libobjc.A.dylib", isInCache: false))
  }
}

struct LooseLibraryTests {
  private static let bundle = "/private/var/containers/Bundle/Application/1/Runner.app"

  private func isLoose(_ path: String) -> Bool {
    HookCheck.isLooseLibrary(path, bundlePath: Self.bundle)
  }

  @Test(arguments: ["Added.dylib", "Frameworks/Added.dylib", "Frameworks/libAdded.DYLIB", "Extra.framework.dylib"])
  func aLibraryOutsideAFrameworkIsFound(name: String) {
    #expect(isLoose("\(Self.bundle)/\(name)"))
    // The system can show the same folder without "/private".
    #expect(isLoose("/var/containers/Bundle/Application/1/Runner.app/\(name)"))
  }

  @Test(arguments: [
    // The program, the frameworks of Flutter and of plugins, and a library inside a framework.
    "Runner", "Frameworks/App.framework/App", "Frameworks/Flutter.framework/Flutter",
    "Frameworks/sqlite3.framework/sqlite3", "Frameworks/Some.framework/libSome.dylib",
    "PlugIns/Share.appex/Share",
    // Swift libraries that Xcode adds for old iOS versions.
    "Frameworks/libswiftCore.dylib", "Frameworks/libswift_Concurrency.dylib",
    // Libraries of Xcode: a debug build, a preview, the sanitizers and the tests.
    "Runner.debug.dylib", "__preview.dylib", "Frameworks/libclang_rt.asan_ios_dynamic.dylib",
    "Frameworks/libXCTestSwiftSupport.dylib", "Frameworks/lib_TestingInterop.dylib",
  ])
  func aNormalFileOfAnAppIsNotFound(name: String) {
    #expect(!isLoose("\(Self.bundle)/\(name)"))
  }

  @Test func aLibraryOutsideTheAppIsNoLooseLibrary() {
    #expect(!isLoose("/usr/lib/libobjc.A.dylib"))
    #expect(!isLoose("/private/var/containers/Bundle/Application/1/Runner.app.dylib"))
  }
}

struct MultiInstanceTests {
  private static let app = "11111111-2222-3333-4444-555555555555"
  private static let guest = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"

  @Test(arguments: [
    "/var/mobile/Containers/Data/Application/\(app)",
    "/private/var/mobile/Containers/Data/Application/\(app)/",
    // An app extension, and an app of a company on its own volume.
    "/private/var/mobile/Containers/Data/PluginKitPlugin/\(app)",
    "/private/var/PersonaVolumes/\(guest)/Containers/Data/Application/\(app)",
  ])
  func theFolderThatTheSystemGivesIsNormal(path: String) {
    #expect(MultiInstanceCheck.isInsideOtherApp(path) == false)
  }

  @Test(arguments: [
    "/private/var/mobile/Containers/Data/Application/\(app)/Documents/Data/Application/\(guest)",
    "/var/mobile/Containers/Shared/AppGroup/\(app)/LiveContainer/Data/Application/\(guest)",
  ])
  func theFolderInsideAHostAppIsFound(path: String) {
    #expect(MultiInstanceCheck.isInsideOtherApp(path) == true)
  }

  @Test(arguments: [
    // An app can give another home folder to its own code.
    "/var/mobile/Containers/Data/Application/\(app)/Documents",
    "/var/mobile/Containers/Shared/AppGroup/\(app)", "/var/mobile", "/", "",
  ])
  func anotherFolderIsNoAnswer(path: String) {
    #expect(MultiInstanceCheck.isInsideOtherApp(path) == nil)
  }

  /// A program file with one load command for each value.
  private func isLibrary(type: Int32, commands: [Int32], magic: UInt32 = MH_MAGIC_64, size: UInt32 = 16) -> Bool? {
    var header = mach_header_64()
    header.magic = magic
    header.filetype = UInt32(type)
    header.ncmds = UInt32(commands.count)
    header.sizeofcmds = UInt32(commands.count * 16)
    var data = withUnsafeBytes(of: header) { Data($0) }
    for command in commands {
      withUnsafeBytes(of: load_command(cmd: UInt32(command), cmdsize: size)) { data.append(contentsOf: $0) }
      data.append(Data(count: 8))
    }
    return data.withUnsafeBytes { MultiInstanceCheck.isLibrary($0.baseAddress!) }
  }

  @Test func aProgramThatAHostMadeALibraryIsFound() {
    #expect(isLibrary(type: MH_EXECUTE, commands: [LC_SEGMENT_64, LC_UUID, LC_CODE_SIGNATURE]) == false)
    #expect(isLibrary(type: MH_DYLIB, commands: [LC_SEGMENT_64]) == true)
    // The host can write the old type back. The identifier of the library stays.
    #expect(isLibrary(type: MH_EXECUTE, commands: [LC_SEGMENT_64, LC_UUID, LC_ID_DYLIB]) == true)
  }

  @Test func aBrokenHeaderIsNoAnswer() {
    #expect(isLibrary(type: MH_EXECUTE, commands: [LC_SEGMENT_64], magic: MH_MAGIC) == nil)
    #expect(isLibrary(type: MH_EXECUTE, commands: [LC_SEGMENT_64], size: 0) == nil)
    #expect(isLibrary(type: MH_EXECUTE, commands: [LC_SEGMENT_64], size: 4096) == nil)
  }

  @Test func theProgramOfThisProcessIsFoundAndIsNoLibrary() throws {
    let header = try #require(MultiInstanceCheck.mainProgramHeader())
    #expect(MultiInstanceCheck.isLibrary(header) == false)
  }

  @Test func aSourceWithNoAnswerIsNotClean() {
    typealias Check = MultiInstanceCheck
    #expect(Check.verdict(isInsideOtherApp: false, isLibrary: false) == result(.multiInstance, .clean))
    #expect(
      Check.verdict(isInsideOtherApp: true, isLibrary: true)
        == result(.multiInstance, .detected, ["data_folder_inside_other_app", "main_program_is_library"]))
    #expect(
      Check.verdict(isInsideOtherApp: nil, isLibrary: true)
        == result(.multiInstance, .detected, ["main_program_is_library"]))
    #expect(
      Check.verdict(isInsideOtherApp: nil, isLibrary: nil)
        == result(.multiInstance, .unknown, ["data_folder_unknown_form", "main_program_unreadable"]))
  }

  @Test func theSimulatorIsNotSupported() {
    #expect(MultiInstanceCheck.check() == result(.multiInstance, .notSupported, ["simulator"]))
  }
}

struct IntegrityTests {
  private func check(teamIds: [String], bundleIds: [String] = [], prefix: String? = "ABCDE12345") -> CheckResultMessage {
    let config = NativeConfigMessage(
      androidSigningCertificateHashes: [], androidPackageNames: [], androidAllowedInstallers: [],
      androidBlockedPackageNames: [], androidWatchedPackageNames: [], androidBlockedSigningCertificateHashes: [],
      androidRiskyPermissionSets: [], androidTrustedAppSources: [], androidAcceptedApps: [], androidTrustedBootKeys: [],
      iosBundleIds: bundleIds, iosTeamIds: teamIds, iosAllowedMarketplaces: [], iosAccessoryLocationIsThreat: false,
      iosDenyDebugger: false, timeToleranceSeconds: 300)
    return AppChecks.integrity(config: config, readPrefix: { prefix })
  }

  @Test(arguments: ["abcde12345", " ABCDE12345", "ABCDE 12345", "ABCDE1234", ""])
  func aTeamIdWithAWrongFormIsUnknown(teamId: String) {
    let expected = result(.appIntegrity, .unknown, ["bad_team_id_configuration"])
    #expect(check(teamIds: [teamId]) == expected)
    #expect(check(teamIds: ["ZZZZZ99999", teamId]) == expected)
    #expect(check(teamIds: [teamId], prefix: nil) == expected)
  }

  @Test func aTeamIdWithAWrongFormHidesNoWrongBundleIdentifier() {
    #expect(
      check(teamIds: ["abcde12345"], bundleIds: ["other.app"])
        == result(.appIntegrity, .detected, ["bundle_identifier"]))
  }

  @Test func aTeamIdWithTheCorrectFormIsCompared() {
    #expect(check(teamIds: ["ABCDE12345"]) == result(.appIntegrity, .clean))
    #expect(check(teamIds: ["ZZZZZ99999"]) == result(.appIntegrity, .detected, ["team_identifier"]))
    #expect(check(teamIds: ["ABCDE12345"], prefix: nil) == result(.appIntegrity, .unknown, ["team_identifier_unavailable"]))
  }
}

@MainActor struct LiveMonitorTests {
  @Test func theObserversEndWithTheMonitor() {
    var monitor: LiveMonitor? = LiveMonitor(emit: { _ in }, onClockChanged: {})
    monitor?.start(threats: [.screenshot, .screenRecording, .timeSpoofing, .ongoingCall])
    weak var observer = monitor?.observers.first
    #expect(observer != nil)

    autoreleasepool { monitor = nil }

    // The notification center keeps an observer until its removal.
    #expect(observer == nil)
  }

  @Test func thePluginEndsWithTheEngine() async throws {
    weak var plugin: RuntimeGuardPlugin?
    autoreleasepool {
      let engine = FlutterEngine(name: "test", project: nil, allowHeadlessExecution: true)
      engine.run(withEntrypoint: "none")
      let instance = RuntimeGuardPlugin(messenger: engine.binaryMessenger)
      RuntimeGuardHostApiSetup.setUp(binaryMessenger: engine.binaryMessenger, api: instance)
      plugin = instance
    }
    for _ in 0..<50 where plugin != nil { try await Task.sleep(nanoseconds: 100_000_000) }
    #expect(plugin == nil)
  }
}

@MainActor struct AppSwitcherCoverTests {
  private let cover = AppSwitcherCover()

  private func post(_ name: Notification.Name, _ object: Any? = nil) {
    NotificationCenter.default.post(name: name, object: object)
  }

  @Test func theCoverShowsOnlyWhileTheAppIsNotActive() {
    defer { cover.setEnabled(false) }

    cover.setEnabled(true)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount > 0)

    post(UIApplication.didBecomeActiveNotification)
    #expect(cover.coverCount == 0)

    cover.setEnabled(false)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount == 0)
  }

  @Test func aWindowStaysCoveredWhenAnotherWindowMakesTheAppActive() throws {
    defer { cover.setEnabled(false) }
    let scene = try #require(windowScenes.first)

    cover.setEnabled(true)
    post(UIScene.willDeactivateNotification, scene)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount == scene.windows.count)

    post(UIApplication.didBecomeActiveNotification)
    #expect(cover.coverCount == scene.windows.count)

    post(UIScene.didActivateNotification, scene)
    #expect(cover.coverCount == 0)
  }

  @Test func aWindowThatTheAppTookOutOfItsSceneLosesItsCover() throws {
    defer { cover.setEnabled(false) }
    let scene = try #require(windowScenes.first)
    let window = UIWindow(windowScene: scene)
    window.isHidden = false

    cover.setEnabled(true)
    post(UIScene.willDeactivateNotification, scene)
    #expect(!window.subviews.filter { $0 is UIVisualEffectView }.isEmpty)

    window.windowScene = nil
    post(UIScene.didActivateNotification, scene)
    #expect(window.subviews.filter { $0 is UIVisualEffectView }.isEmpty)
  }

  /// Runs only on an iPad, and only when `UIApplicationSupportsMultipleScenes`
  /// is true in the Info.plist of the example. It is false there, so set it
  /// for the run.
  @Test(.enabled { await MainActor.run { UIApplication.shared.supportsMultipleScenes } })
  func onlyTheWindowThatIsNotActiveIsCovered() async throws {
    let first = try #require(windowScenes.first)
    cover.setEnabled(true)
    defer { cover.setEnabled(false) }

    UIApplication.shared.requestSceneSessionActivation(nil, userActivity: nil, options: nil, errorHandler: nil)
    var second: UIWindowScene?
    for _ in 0..<100 where second == nil {
      try await Task.sleep(nanoseconds: 100_000_000)
      second = windowScenes.first { $0 !== first && $0.activationState == .foregroundActive && !$0.windows.isEmpty }
    }
    let other = try #require(second)
    defer { UIApplication.shared.requestSceneSessionDestruction(other.session, options: nil, errorHandler: nil) }

    post(UIScene.didActivateNotification, first)
    post(UIScene.didActivateNotification, other)
    #expect(!isCovered(first) && !isCovered(other))

    post(UIScene.willDeactivateNotification, first)
    #expect(isCovered(first) && !isCovered(other))

    post(UIScene.willDeactivateNotification, other)
    #expect(isCovered(first) && isCovered(other))

    post(UIScene.didActivateNotification, other)
    #expect(isCovered(first) && !isCovered(other))
  }

  private var windowScenes: [UIWindowScene] {
    UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
  }

  private func isCovered(_ scene: UIWindowScene) -> Bool {
    scene.windows.contains { $0.subviews.contains { $0 is UIVisualEffectView } }
  }
}

/// The tests share the clipboard of the simulator, so they run one by one.
@Suite(.serialized) @MainActor struct CopySensitiveTests {
  private let plugin = RuntimeGuardPlugin(messenger: NoMessenger())

  @Test func theTextIsOnTheClipboard() throws {
    defer { UIPasteboard.general.items = [] }

    #expect(try plugin.copySensitive(text: "1234", expiryMilliseconds: 60_000))
    #expect(UIPasteboard.general.string == "1234")
  }

  @Test func theTextGoesAwayAfterTheExpiry() async throws {
    defer { UIPasteboard.general.items = [] }

    #expect(try plugin.copySensitive(text: "1234", expiryMilliseconds: 1_000))
    try await Task.sleep(nanoseconds: 3_000_000_000)
    #expect(!UIPasteboard.general.hasStrings)
  }
}

private final class NoMessenger: NSObject, FlutterBinaryMessenger {
  func send(onChannel channel: String, message: Data?) {}
  func send(onChannel channel: String, message: Data?, binaryReply callback: FlutterBinaryReply?) {}
  func setMessageHandlerOnChannel(
    _ channel: String, binaryMessageHandler handler: FlutterBinaryMessageHandler?
  ) -> FlutterBinaryMessengerConnection { 0 }
  func cleanUpConnection(_ connection: FlutterBinaryMessengerConnection) {}
}
