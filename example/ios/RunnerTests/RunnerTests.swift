import UIKit
import CoreLocation
import Flutter
import LocalAuthentication
import MachO
import ObjectiveC
import Security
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
    #expect(found.reasons == ["developer_image_mounted", "unread:developer_image_unreadable"])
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

struct TweakFolderTests {
  @Test func aTweakFolderInsideASystemFolderIsNotTrusted() {
    func isTrusted(_ path: String) -> Bool { HookCheck.isTrustedLocation(path, bundlePath: "/var/a/Runner.app") }
    #expect(!isTrusted("/usr/lib/TweakInject/Neutral.dylib"))
    #expect(!isTrusted("/usr/lib/ellekit/libinjector.dylib"))
    #expect(isTrusted("/usr/lib/libobjc.A.dylib"))
    #expect(isTrusted("/var/a/Runner.app/Frameworks/App.framework/App"))
  }
}

struct ProxyTests {
  @Test func eachKindOfProxyIsFound() {
    #expect(NetworkCheck.proxySignals([:]).isEmpty)
    #expect(NetworkCheck.proxySignals(["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]).isEmpty)
    #expect(NetworkCheck.proxySignals(["HTTPEnable": 1]) == ["http_proxy"])
    #expect(NetworkCheck.proxySignals(["HTTPSEnable": 1]) == ["https_proxy"])
    #expect(NetworkCheck.proxySignals(["SOCKSEnable": 1]) == ["socks_proxy"])
    #expect(NetworkCheck.proxySignals(["ProxyAutoConfigEnable": 1]) == ["automatic_proxy"])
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

/// The last test changes a code page of the system in this process, and the
/// page stays a private copy, so the tests run one by one.
@Suite(.serialized) struct SystemCodeTests {
  private var checkTrust: UnsafeRawPointer {
    let function: @convention(c) (SecTrust, UnsafeMutablePointer<CFError?>?) -> Bool = SecTrustEvaluateWithError
    return unsafeBitCast(function, to: UnsafeRawPointer.self)
  }

  @Test func theCodeOfTheSystemIsShared() {
    #expect(SystemCode.isPrivateCopy(checkTrust) == false)
    #expect(SystemCode.changedFunctions().isEmpty)
  }

  @Test func memoryWithNoFileIsAPrivateCopy() {
    let memory = UnsafeMutableRawPointer.allocate(byteCount: 1, alignment: 1)
    defer { memory.deallocate() }
    memory.storeBytes(of: 1, as: UInt8.self)
    #expect(SystemCode.isPrivateCopy(memory) == true)
  }

  @Test func whenEachFunctionLooksChangedThereIsNoSign() {
    #expect(SystemCode.changed(in: [("a", true), ("b", true), ("c", nil)]).isEmpty)
    #expect(SystemCode.changed(in: [("a", nil)]).isEmpty)
    #expect(SystemCode.changed(in: [("a", true), ("b", false), ("c", nil)]) == ["a"])
  }

  /// Writes the byte that is already there: the kernel makes the private
  /// copy at the write, as for a hook, and the code stays correct.
  @Test func aChangedCodePageIsFound() {
    let size = UInt(vm_page_size)
    let page = UInt(bitPattern: checkTrust) & ~(size - 1)
    let copy: vm_prot_t = 0x10
    #expect(vm_protect(mach_task_self_, page, size, 0, VM_PROT_READ | VM_PROT_WRITE | copy) == KERN_SUCCESS)
    let byte = UnsafeMutablePointer<UInt8>(bitPattern: page)!
    byte.pointee = byte.pointee
    #expect(vm_protect(mach_task_self_, page, size, 0, VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS)

    #expect(SystemCode.isPrivateCopy(checkTrust) == true)
    #expect(SystemCode.changedFunctions() == ["SecTrustEvaluateWithError"])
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
        == result(.multiInstance, .detected, ["main_program_is_library", "unread:data_folder_unknown_form"]))
    #expect(
      Check.verdict(isInsideOtherApp: nil, isLibrary: nil)
        == result(.multiInstance, .unknown, ["data_folder_unknown_form", "main_program_unreadable"]))
  }

  @Test func theSimulatorIsNotSupported() {
    #expect(MultiInstanceCheck.check() == result(.multiInstance, .notSupported, ["simulator"]))
  }
}

private func nativeConfig(bundleIds: [String] = [], teamIds: [String] = []) -> NativeConfigMessage {
  NativeConfigMessage(
    androidSigningCertificateHashes: [], androidPackageNames: [], androidAllowedInstallers: [],
    androidBlockedPackageNames: [], androidWatchedPackageNames: [], androidBlockedSigningCertificateHashes: [],
    androidRiskyPermissionSets: [], androidTrustedAppSources: [], androidAcceptedApps: [], androidTrustedBootKeys: [],
    iosBundleIds: bundleIds, iosTeamIds: teamIds, iosAllowedMarketplaces: [], iosAccessoryLocationIsThreat: false,
    iosDenyDebugger: false, timeToleranceSeconds: 300)
}

struct IntegrityTests {
  private func check(teamIds: [String], bundleIds: [String] = [], prefix: String? = "ABCDE12345") -> CheckResultMessage {
    AppChecks.integrity(config: nativeConfig(bundleIds: bundleIds, teamIds: teamIds), readPrefix: { prefix })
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
        == result(.appIntegrity, .detected, ["bundle_identifier", "unread:bad_team_id_configuration"]))
  }

  @Test func aTeamIdWithTheCorrectFormIsCompared() {
    #expect(check(teamIds: ["ABCDE12345"]) == result(.appIntegrity, .clean))
    #expect(check(teamIds: ["ZZZZZ99999"]) == result(.appIntegrity, .detected, ["team_identifier"]))
    #expect(check(teamIds: ["ABCDE12345"], prefix: nil) == result(.appIntegrity, .unknown, ["team_identifier_unavailable"]))
  }
}

private let second: Int64 = 1_000
private let minute = 60 * second
private let hour = 60 * minute
private let day = 24 * hour
private let tolerance = 5 * minute
/// The trusted time of the cases.
private let trustedTime: Int64 = 1_800_000_000_000

/// The same numbers in each run.
private struct SeededNumbers: RandomNumberGenerator {
  var state: UInt64

  mutating func next() -> UInt64 {
    state &+= 0x9E37_79B9_7F4A_7C15
    var value = state
    value = (value ^ (value >> 30)) &* 0xBF58_476D_1CE4_E5B9
    value = (value ^ (value >> 27)) &* 0x94D0_49BB_1331_11EB
    return value ^ (value >> 31)
  }
}

/// The cases of `ClockRuleTest.kt` with no boot identifier, and the awake time of iOS.
struct ClockRuleTests {
  /// The trusted time came 10 hours after the start of the device, the last
  /// check 2 hours later. The device was in sleep for 4 of the 12 hours.
  private let record = ClockRecord(
    trusted: trustedTime, error: minute, trustedTick: 10 * hour, lastTick: 12 * hour, lastAwake: 8 * hour,
    isExact: true)

  /// The lower limit at the last tick of `record`.
  private let savedFloor = trustedTime + 2 * hour - minute - 2 * hour / 10_000

  /// The wall time is the time after `trustedTime`.
  private func assess(
    tick: Int64, wall: Int64, awake: Int64? = nil, isSameProcess: Bool = false, saved: ClockRecord? = nil
  ) -> ClockAnswer {
    let now = ClockReading(
      tick: tick, awake: awake ?? tick * 2 / 3, wall: trustedTime + wall, isSameProcess: isSameProcess)
    return ClockRule.assess(saved ?? record, now: now, tolerance: tolerance)
  }

  private func expect(
    _ answer: ClockAnswer, _ state: CheckState, _ reason: String?, sourceLocation: SourceLocation = #_sourceLocation
  ) {
    #expect(answer.state == state, sourceLocation: sourceLocation)
    #expect(answer.reason == reason, sourceLocation: sourceLocation)
  }

  private func changed(_ record: ClockRecord, _ change: (inout ClockRecord) -> Void) -> ClockRecord {
    var copy = record
    change(&copy)
    return copy
  }

  @Test func inTheSameProcessARightClockIsCleanAndAWrongOneIsASkew() {
    let moved = changed(record) {
      $0.lastTick = 13 * hour
      $0.lastAwake = 9 * hour
    }
    let right = assess(tick: 13 * hour, wall: 3 * hour, awake: 9 * hour, isSameProcess: true)
    expect(right, .clean, nil)
    #expect(right.record == moved)

    let behind = assess(tick: 13 * hour, wall: 2 * hour, awake: 9 * hour, isSameProcess: true)
    expect(behind, .detected, "clock_skew")
    #expect(behind.record == moved, "the wrong clock is not saved")
    expect(assess(tick: 13 * hour, wall: 27 * hour, isSameProcess: true), .detected, "clock_skew")
    expect(assess(tick: 13 * hour, wall: -trustedTime, isSameProcess: true), .detected, "clock_skew")
  }

  @Test func theLimitIsTheToleranceAndTheErrorOfTheTrustedTimeAndOfTheTick() {
    let limit = tolerance + minute + 10 * hour / 10_000
    func answer(_ difference: Int64) -> CheckState {
      assess(tick: 20 * hour, wall: 10 * hour + difference, isSameProcess: true).state
    }

    #expect(answer(limit) == .clean)
    #expect(answer(limit + 1) == .detected)
    #expect(answer(-limit) == .clean)
    #expect(answer(-limit - 1) == .detected)
  }

  @Test func afterARestartOfTheDeviceOnlyAClockBelowTheLowerLimitIsFound() throws {
    let behind = assess(tick: hour / 4, wall: hour, awake: hour / 8)
    expect(behind, .detected, "clock_behind")
    let lowerLimit = ClockRecord(
      trusted: savedFloor, error: 0, trustedTick: 0, lastTick: hour / 4, lastAwake: hour / 8, isExact: false)
    #expect(behind.record == lowerLimit)

    expect(assess(tick: hour / 4, wall: 5 * hour / 2), .unknown, "not_verified_since_reboot")
    expect(assess(tick: hour / 4, wall: 30 * day), .unknown, "not_verified_since_reboot")

    // The next checks of the new run go on with the lower limit.
    let next = assess(tick: hour, wall: 30 * day, saved: lowerLimit)
    expect(next, .unknown, "not_verified_since_reboot")
    #expect(next.record?.lastTick == hour)
    expect(assess(tick: hour, wall: 2 * hour, saved: lowerLimit), .detected, "clock_behind")
  }

  @Test func afterARestartOfTheAppARightClockIsUnknownAndNeverClean() {
    expect(assess(tick: 13 * hour, wall: 3 * hour), .unknown, "same_boot_not_proved")
    expect(assess(tick: 13 * hour, wall: 2 * hour), .detected, "clock_behind")
    expect(assess(tick: 13 * hour, wall: 6 * hour), .detected, "clock_ahead")
    expect(assess(tick: 13 * hour, wall: 30 * day), .unknown, "not_verified_since_reboot")
  }

  /// Row A7: after a restart of the device, the clock would show the last saved time plus the full tick.
  @Test func aClockIsAheadOnlyBeforeTheEarliestTimeOfANewRun() {
    let earliest = savedFloor - trustedTime + 13 * hour - 13 * hour / 10_000 - tolerance

    let ahead = assess(tick: 13 * hour, wall: earliest - 1)
    expect(ahead, .detected, "clock_ahead")
    #expect(ahead.record == record, "the tick can be the one of a new run")
    expect(assess(tick: 13 * hour, wall: earliest), .unknown, "not_verified_since_reboot")

    let limit = tolerance + minute + 3 * hour / 10_000
    expect(assess(tick: 13 * hour, wall: 3 * hour + limit), .unknown, "same_boot_not_proved")
    expect(assess(tick: 13 * hour, wall: 3 * hour + limit + 1), .detected, "clock_ahead")
  }

  /// Row P6: the time without sleep and the time in sleep never go down in one run.
  @Test(arguments: [8 * hour - 5 * second - 1, 9 * hour + 5 * second + 1])
  func aLowerAwakeOrSleepTimeProvesARestart(awake: Int64) {
    let answer = assess(tick: 13 * hour, wall: 3 * hour, awake: awake)

    expect(answer, .unknown, "not_verified_since_reboot")
    let lowerLimit = changed(record) {
      $0.isExact = false
      $0.lastTick = 13 * hour
      $0.lastAwake = awake
    }
    #expect(answer.record == lowerLimit)
    // The lower limit stays, and this process is a better proof.
    expect(assess(tick: 13 * hour, wall: 2 * hour, awake: awake), .detected, "clock_behind")
    expect(assess(tick: 13 * hour, wall: 3 * hour, awake: awake, isSameProcess: true), .clean, nil)
  }

  @Test(arguments: [8 * hour - 5 * second, 9 * hour + 5 * second])
  func anAwakeTimeThatIsALittleLowerProvesNoRestart(awake: Int64) {
    expect(assess(tick: 13 * hour, wall: 3 * hour, awake: awake), .unknown, "same_boot_not_proved")
  }

  @Test func anExactRecordOfAnotherProcessGetsANewLastTickOnlyNearTheLine() {
    #expect(assess(tick: 13 * hour, wall: 3 * hour).record?.lastTick == 13 * hour)
    #expect(assess(tick: 13 * hour, wall: 30 * day).record == record)

    // The trusted time came 2 minutes after a start, so a quick restart looks the same.
    let early = changed(record) {
      $0.trustedTick = 2 * minute
      $0.lastTick = 2 * minute
      $0.lastAwake = 2 * minute
    }
    #expect(assess(tick: 3 * minute, wall: minute, awake: 3 * minute, saved: early).record == early)
  }

  /// The server was 1 minute ahead, and the trusted time came 11.5 minutes
  /// after a start. Then a quick restart, with a clock that is 5 minutes
  /// behind for 10 hours and then right. All this is inside the limits.
  @Test func aQuickRestartLooksLikeTheSameRunAndGivesNoFalseSignLater() {
    var saved: ClockRecord? = changed(record) {
      $0.trustedTick = 23 * minute / 2
      $0.lastTick = 23 * minute / 2
      $0.lastAwake = 23 * minute / 2
    }
    for (tick, clockError) in [(12 * minute, -tolerance), (10 * hour, -tolerance), (10 * hour + minute, 0)] {
      let answer = assess(tick: tick, wall: tick - minute + clockError, awake: tick, saved: saved)
      #expect(answer.state == .unknown, "\(answer.reason ?? "")")
      saved = answer.record
    }
  }

  @Test func aTickThatIsALittleLowerIsTwoReadsInTheWrongOrder() {
    let answer = assess(tick: 12 * hour - 5 * second, wall: 2 * hour, isSameProcess: true)

    expect(answer, .clean, nil)
    #expect(answer.record == record)
  }

  @Test func withNoTrustedTimeEachClockIsUnknown() {
    for wall in [0, trustedTime, trustedTime + 365 * day] {
      let now = ClockReading(tick: hour, awake: hour, wall: wall, isSameProcess: false)
      let answer = ClockRule.assess(nil, now: now, tolerance: tolerance)
      expect(answer, .unknown, "no_trusted_time")
      #expect(answer.record == nil)
    }
  }

  @Test func randomHistoriesOfAnHonestUserGiveNoSignAndNoLowerLimitAboveTheRealTime() {
    var numbers = SeededNumbers(state: 20_261_224)
    let problems = (0..<40_000).compactMap { _ -> String? in
      var device = HonestDevice(numbers: numbers)
      defer { numbers = device.numbers }
      return device.run()
    }
    #expect(problems.isEmpty, "\(problems.count) histories, for example \(problems.first ?? "")")
  }

  /// A device whose clock is wrong by the tolerance at most, a server that is
  /// wrong by one minute at most, and a tick with an error of up to 80 parts
  /// in a million.
  private struct HonestDevice {
    var numbers: SeededNumbers
    private var real = trustedTime
    private var tick: Int64
    private var awake: Int64
    private let speed: Double
    private var saved: ClockRecord?
    private var isSameProcess = false

    init(numbers: SeededNumbers) {
      var numbers = numbers
      tick = Int64.random(in: 0..<day, using: &numbers)
      awake = tick / 2
      speed = 1 + Double.random(in: -80...80, using: &numbers) / 1_000_000
      self.numbers = numbers
    }

    private mutating func random(_ range: Range<Int64>) -> Int64 { Int64.random(in: range, using: &numbers) }

    /// The first problem, or nil.
    mutating func run() -> String? {
      for _ in 0..<20 {
        switch random(0..<12) {
        case 0, 1: pass(random(0..<3 * day))
        case 2: pass(random(0..<20 * minute))
        case 3: isSameProcess = false
        case 4: restart(off: random(0..<90 * day))
        case 5: restart(off: random(0..<minute))
        case 6: receiveTrustedTime()
        case 7:
          // A trusted time soon after a start, then a quick restart.
          restart(off: 0)
          pass(random(0..<20 * minute))
          receiveTrustedTime()
          restart(off: 0)
        default: if let problem = check() { return problem }
        }
      }
      return check()
    }

    private mutating func pass(_ milliseconds: Int64) {
      let ticks = Int64(Double(milliseconds) * speed)
      real += milliseconds
      tick += ticks
      awake += random(0..<4) == 0 ? ticks : random(0..<ticks + 1)
    }

    private mutating func restart(off: Int64) {
      tick = random(5 * second..<2 * minute)
      awake = tick
      real += off + tick
      isSameProcess = false
    }

    private mutating func receiveTrustedTime() {
      saved = ClockRecord(
        trusted: real + random(-minute..<minute), error: minute, trustedTick: tick, lastTick: tick,
        lastAwake: awake, isExact: true)
      isSameProcess = true
    }

    private mutating func check() -> String? {
      // Another thread can save a later tick between the two reads of this one.
      let late = random(0..<4 * second)
      let now = ClockReading(
        tick: tick - late, awake: awake - random(0..<late + 1), wall: real - late + random(-tolerance..<tolerance),
        isSameProcess: isSameProcess)
      let answer = ClockRule.assess(saved, now: now, tolerance: tolerance)
      if answer.state == .detected { return "\(answer.reason ?? "") \(String(describing: saved)) \(now)" }
      if let next = answer.record, next.floor(at: now.tick) > real - late { return "\(next) is above \(real)" }
      // Some checks cannot save.
      if random(0..<10) != 0 { saved = answer.record }
      return nil
    }
  }

  @Test func aClockChangeInTheSameProcessIsAlwaysFoundAndAMoveBackAlsoAfterAnAppRestart() {
    var numbers = SeededNumbers(state: 20_261_224)
    for _ in 0..<1_000 {
      let tick = 12 * hour + Int64.random(in: 0..<100 * day, using: &numbers)
      let change = Int64.random(in: 20 * minute..<400 * day, using: &numbers)
      for wall in [tick - 10 * hour + change, tick - 10 * hour - change] {
        expect(assess(tick: tick, wall: wall, isSameProcess: true), .detected, "clock_skew")
      }
      expect(assess(tick: tick, wall: tick - 10 * hour - change), .detected, "clock_behind")
    }
  }
}

/// The cases of `ClockRecordStoreTest.kt` that iOS can have: one process at a time.
struct ClockRecordStoreTests {
  /// The clocks and the Keychain of a device that the test controls.
  private final class FakeDevice {
    var tick = 10 * hour
    var awake = 8 * hour
    var wall = trustedTime
    var text: String?
    var isLocked = false
    private(set) var writes = 0
    /// Runs at each read of the device clock.
    var onWallRead: () -> Void = {}
    /// Runs at each read of the Keychain.
    var onRead: () -> Void = {}

    /// Each store is one process of the app.
    func startApp() -> ClockRecordStore {
      ClockRecordStore(
        tick: { self.tick }, awake: { self.awake },
        wall: {
          defer { self.onWallRead() }
          return self.wall
        },
        read: {
          self.onRead()
          if self.isLocked { return .unavailable }
          return self.text.map { .value($0, accessGroup: nil) } ?? .missing
        },
        write: {
          if self.isLocked { return false }
          self.writes += 1
          self.text = $0
          return true
        })
    }

    func pass(_ milliseconds: Int64) {
      tick += milliseconds
      awake += milliseconds
      wall += milliseconds
    }

    var record: ClockRecord? { text.flatMap(ClockRecordStore.decode) }
  }

  private let device = FakeDevice()

  /// The reason, or "clean".
  private func answer(_ app: ClockRecordStore) -> String {
    let answer = app.check(tolerance: tolerance)
    return answer.reason ?? (answer.state == .clean ? "clean" : "no reason")
  }

  private func saveTrustedTime() {
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    app.save()
  }

  @Test func aCheckDirectlyAfterTheTrustedTimeSeesItAndSavesIt() {
    let app = device.startApp()
    #expect(answer(app) == "no_trusted_time")
    #expect(device.writes == 0)
    app.setTrustedTime(trustedTime)
    #expect(answer(app) == "clean")
    app.setTrustedTime(trustedTime - day)
    #expect(answer(app) == "clock_skew", "a new trusted time replaces the old one, also a lower one")
    app.setTrustedTime(trustedTime)
    #expect(answer(app) == "clean")
    #expect(device.record?.trusted == trustedTime)
  }

  @Test func aTrustedTimeAfterEachServerResponseDoesNotWriteEachTime() {
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    #expect(answer(app) == "clean")
    let writes = device.writes
    for _ in 0..<20 {
      device.pass(2_000)
      app.setTrustedTime(device.wall + 500)
      app.save()
      #expect(answer(app) == "clean")
    }
    #expect(device.writes == writes)

    device.pass(60_000)
    #expect(answer(app) == "clean")
    #expect(device.record?.lastTick == device.tick)
    app.setTrustedTime(device.wall + 500)
    app.save()
    #expect(device.record?.trusted == device.wall + 500, "a time after one minute counts")
    app.setTrustedTime(device.wall + 5_000)
    app.save()
    #expect(device.record?.trusted == device.wall + 5_000, "a time that is different counts at once")
  }

  @Test func theNextProcessFindsAClockChangeFromTheTimeWhenNoProcessRan() {
    saveTrustedTime()

    device.pass(5 * hour)
    #expect(answer(device.startApp()) == "same_boot_not_proved")
    device.wall += 6 * hour
    #expect(answer(device.startApp()) == "clock_ahead")
    device.wall -= 12 * hour
    #expect(answer(device.startApp()) == "clock_behind")
  }

  @Test func theFirstTrustedTimeAfterARestartWinsOverTheRecordFromBeforeIt() {
    saveTrustedTime()

    device.tick = hour
    device.awake = hour
    device.wall += hour
    let app = device.startApp()
    #expect(answer(app) == "not_verified_since_reboot")
    app.setTrustedTime(device.wall)
    #expect(answer(app) == "clean")
    #expect(answer(app) == "clean")
    #expect(answer(device.startApp()) == "same_boot_not_proved")
  }

  @Test func theTickIsTheOneOfTheArrivalNotOfTheWrite() {
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    device.pass(2 * hour)
    app.save()

    #expect(device.record?.trustedTick == 10 * hour)
    #expect(answer(app) == "clean")
  }

  @Test func aLateSaveDoesNotRemoveTheLastTickOfACheck() {
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    device.pass(hour)
    _ = answer(app)
    app.save()

    #expect(device.record?.lastTick == 11 * hour)
    #expect(device.record?.lastAwake == 9 * hour)
  }

  @Test func aBrokenAHalfAndANewerRecordCountAsNoTrustedTimeAndStayAsTheyAre() throws {
    saveTrustedTime()
    let full = try #require(device.text)
    let broken = [
      "", "x", "{}", String(full.dropLast()), String(full.prefix(full.count / 2)), full + "}",
      full.replacingOccurrences(of: "\"version\":1", with: "\"version\":2"),
      // A sum with it would stop the app.
      full.replacingOccurrences(of: "\(trustedTime)", with: "\(Int64.max)"),
    ]

    for text in broken {
      #expect(text != full)
      device.text = text
      #expect(answer(device.startApp()) == "no_trusted_time", "\(text)")
      #expect(device.text == text)
    }
  }

  @Test func aLockedKeychainIsUnknownAndIsNotWritten() {
    saveTrustedTime()
    let text = device.text
    let writes = device.writes
    device.isLocked = true

    let app = device.startApp()
    #expect(answer(app) == "state_not_readable")
    device.isLocked = false
    #expect(device.text == text && device.writes == writes)
    #expect(answer(app) == "same_boot_not_proved")
  }

  @Test func theTrustedTimeOfThisProcessCountsWhenTheKeychainIsLockedAndIsSavedLater() {
    device.isLocked = true
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    app.save()
    device.pass(hour)
    #expect(answer(app) == "clean")
    device.wall += hour
    #expect(answer(app) == "clock_skew")
    #expect(device.text == nil)

    device.isLocked = false
    #expect(answer(app) == "clock_skew")
    #expect(device.record?.trustedTick == 10 * hour)
  }

  @Test func aProcessThatStopsBetweenTheClockReadsTriesAgain3Times() {
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    var stops = 1
    device.onWallRead = {
      if stops > 0 { self.device.pass(hour) }
      stops -= 1
    }
    #expect(answer(app) == "clean")

    stops = 3
    #expect(answer(app) == "clock_not_readable")
  }

  /// With one lock for both, this test does not end.
  @Test func theTrustedTimeDoesNotWaitForTheKeychain() {
    let app = device.startApp()
    device.onRead = { app.setTrustedTime(trustedTime) }

    #expect(answer(app) == "no_trusted_time")
    #expect(answer(app) == "clean")
  }

  @Test func threadsThatSetSaveAndCheckAtTheSameTimeGetNoFalseAnswer() {
    let app = device.startApp()
    app.setTrustedTime(trustedTime)
    let lock = NSLock()
    var answers: Set<String> = []

    DispatchQueue.concurrentPerform(iterations: 400) { number in
      if number % 4 == 0 { app.setTrustedTime(trustedTime) }
      if number % 4 == 1 { app.save() }
      let text = answer(app)
      lock.lock()
      answers.insert(text)
      lock.unlock()
    }

    #expect(answers == ["clean"])
    #expect(device.record?.trusted == trustedTime)
  }

  /// The system can stop the process at each read of the clock, and the Keychain is locked at times.
  @Test func randomHistoriesGiveNoFalseAlarmAndNoFalseClean() {
    for seed in 0..<1_000 {
      var numbers = SeededNumbers(state: UInt64(seed))
      func random(_ range: Range<Int64>) -> Int64 { Int64.random(in: range, using: &numbers) }
      let device = FakeDevice()
      let isHonest = seed % 2 == 0
      var change: Int64 = 0
      device.onWallRead = { if random(0..<20) == 0 { device.pass(random(0..<10 * hour)) } }
      var app = device.startApp()

      for _ in 0..<30 {
        device.isLocked = random(0..<20) == 0
        switch random(0..<10) {
        case 0: device.pass(random(0..<72 * hour))
        case 1:
          let sleep = random(0..<72 * hour)
          device.tick += sleep
          device.wall += sleep
        case 2: app = device.startApp()
        case 3:
          let start = random(3 * second..<2 * minute)
          device.wall += random(0..<1_000 * hour) + start
          device.tick = start
          device.awake = start
          app = device.startApp()
        case 4 where !isHonest:
          let next = random(-200 * hour..<200 * hour)
          device.wall += next - change
          change = next
        case 5, 6:
          app.setTrustedTime(device.wall - change - random(0..<minute))
          if random(0..<2) == 0 { app.save() }
        default:
          let state = app.check(tolerance: tolerance).state
          if isHonest { #expect(state != .detected, "seed \(seed)") }
          if abs(change) > hour { #expect(state != .clean, "seed \(seed)") }
        }
      }
    }
  }
}

/// The real Keychain of the simulator. An app with no signature has none.
@Suite(.serialized) struct KeychainTests {
  private static let item = DeviceOnlyKeychainItem(service: "runtime_guard.test", account: "replace")
  /// Replaces, because an item of a test run that stopped must not turn these tests off.
  private static let hasKeychain = item.replace(with: "probe") && item.delete()

  private func attributes(_ item: DeviceOnlyKeychainItem) -> [String: Any]? {
    var found: CFTypeRef?
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: item.service,
      kSecAttrAccount as String: item.account, kSecReturnAttributes as String: true,
      kSecReturnPersistentRef as String: true,
    ]
    return SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess ? found as? [String: Any] : nil
  }

  private func text(_ item: DeviceOnlyKeychainItem) -> String? {
    guard case .value(let text, _) = item.read() else { return nil }
    return text
  }

  @Test(.enabled(if: hasKeychain)) func aReplacedItemIsTheSameItemWithANewValue() throws {
    let item = Self.item
    defer { _ = item.delete() }

    #expect(item.replace(with: "first"))
    #expect(text(item) == "first")
    let first = try #require(attributes(item))
    #expect(!item.write("second"), "an add cannot replace an item")
    #expect(item.replace(with: "second"))
    #expect(text(item) == "second")

    let second = try #require(attributes(item))
    let reference = kSecValuePersistentRef as String
    #expect(first[reference] as? Data == second[reference] as? Data)
    #expect(second[kSecAttrAccessible as String] as? String
      == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
  }

  private func text(_ item: AppKeychainItem) -> String? {
    guard case .value(let text, _) = item.read() else { return nil }
    return text
  }

  private func isMissing(_ item: AppKeychainItem) -> Bool {
    guard case .missing = item.read() else { return false }
    return true
  }

  @Test(.enabled(if: hasKeychain)) func eachAppHasItsOwnValueAndTakesTheOldSharedOneOnce() {
    let service = "runtime_guard.test"
    let old = DeviceOnlyKeychainItem(service: service, account: "shared")
    let first = AppKeychainItem(service: service, account: "shared", bundleIdentifier: "app.first")
    let second = AppKeychainItem(service: service, account: "shared", bundleIdentifier: "app.second")
    let all = [old] + ["app.first", "app.second"].map {
      DeviceOnlyKeychainItem(service: service, account: "shared.\($0)")
    }
    all.forEach { _ = $0.delete() }
    defer { all.forEach { _ = $0.delete() } }

    #expect(isMissing(first))
    #expect(old.write("old"))
    #expect(text(first) == "old", "an app that updates keeps its value")

    #expect(first.clear())
    #expect(isMissing(first), "the old value does not come back after a reset")
    #expect(text(second) == "old", "a reset in one app does not change the other app")

    #expect(first.write("new"))
    #expect(text(first) == "new")
    #expect(text(second) == "old")
    #expect(text(old) == "old")

    #expect(second.deleteShared())
    #expect(text(old) == nil)
    #expect(text(first) == "new")
    #expect(text(second) == "old")
  }

  @Test(.enabled(if: hasKeychain)) func theTimeCheckUsesTheRealClocksAndSavesOneRecord() throws {
    defer { _ = TimeCheck.item.delete() }
    let now = Int64(Date().timeIntervalSince1970 * 1000)

    TimeCheck.setTrustedTime(serverEpochMilliseconds: now - day)
    #expect(TimeCheck.check(config: nativeConfig()).reasons == ["clock_skew"])
    TimeCheck.setTrustedTime(serverEpochMilliseconds: now)
    TimeCheck.saveTrustedTime()
    #expect(TimeCheck.check(config: nativeConfig()).state == .clean)

    let record = try #require(text(TimeCheck.item).flatMap(ClockRecordStore.decode))
    #expect(record.trusted == now && record.isExact)
    // Sleep is in the tick and not in the awake time.
    #expect(record.lastAwake > 0 && record.lastAwake <= record.lastTick)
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
    defer { cover.setEnabled(false, for: cover) }

    cover.setEnabled(true, for: cover)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount > 0)

    post(UIApplication.didBecomeActiveNotification)
    #expect(cover.coverCount == 0)

    cover.setEnabled(false, for: cover)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount == 0)
  }

  @Test func theCoverStaysWhileOneOfTwoEnginesWantsIt() {
    let first = NSObject()
    let second = NSObject()
    cover.setEnabled(true, for: first)
    cover.setEnabled(false, for: second)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount > 0)

    cover.setEnabled(false, for: first)
    #expect(cover.coverCount == 0)
  }

  @Test func aWindowStaysCoveredWhenAnotherWindowMakesTheAppActive() throws {
    defer { cover.setEnabled(false, for: cover) }
    let scene = try #require(windowScenes.first)

    cover.setEnabled(true, for: cover)
    post(UIScene.willDeactivateNotification, scene)
    post(UIApplication.willResignActiveNotification)
    #expect(cover.coverCount == scene.windows.count)

    post(UIApplication.didBecomeActiveNotification)
    #expect(cover.coverCount == scene.windows.count)

    post(UIScene.didActivateNotification, scene)
    #expect(cover.coverCount == 0)
  }

  @Test func aWindowThatTheAppTookOutOfItsSceneLosesItsCover() throws {
    defer { cover.setEnabled(false, for: cover) }
    let scene = try #require(windowScenes.first)
    let window = UIWindow(windowScene: scene)
    window.isHidden = false

    cover.setEnabled(true, for: cover)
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
    cover.setEnabled(true, for: cover)
    defer { cover.setEnabled(false, for: cover) }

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

struct DeviceDecisionTests {
  private let value = DeviceOnlyKeychainItem.ReadResult.value("A", accessGroup: nil)

  @Test func aKeychainWithNoAnswerIsNeverAThreat() {
    let unknown = DeviceBindingCheck.Decision.report(
      result(.deviceBinding, .unknown, ["device_key_unavailable"]))
    #expect(DeviceBindingCheck.decide(marker: "A", key: .unavailable) == unknown)
    #expect(DeviceBindingCheck.decide(marker: nil, key: .unavailable) == unknown)
    #expect(DeviceIdCheck.decide(current: "A", stored: .unavailable)?.state == .unknown)
  }

  @Test func onlyAMarkerWithNoKeyOrAnotherKeyIsMovedData() {
    #expect(DeviceBindingCheck.decide(marker: nil, key: .missing) == .recordNewKey)
    #expect(DeviceBindingCheck.decide(marker: nil, key: value) == .recordMarker("A"))
    #expect(DeviceBindingCheck.decide(marker: "A", key: value) == .report(result(.deviceBinding, .clean)))
    #expect(
      DeviceBindingCheck.decide(marker: "A", key: .missing)
        == .report(result(.deviceBinding, .detected, ["device_key_missing"])))
    #expect(
      DeviceBindingCheck.decide(marker: "B", key: value)
        == .report(result(.deviceBinding, .detected, ["device_key_changed"])))
  }

  @Test func onlyADifferentVendorIdentifierIsAReinstall() {
    #expect(DeviceIdCheck.decide(current: "A", stored: .missing) == nil)
    #expect(DeviceIdCheck.decide(current: "A", stored: value)?.state == .clean)
    #expect(DeviceIdCheck.decide(current: "B", stored: value)?.reasons == ["vendor_identifier_changed"])
  }

  @Test func onlyDeclaredUrlSchemesAreAsked() {
    #expect(JailbreakCheck.declaredSchemes(nil).isEmpty)
    #expect(JailbreakCheck.declaredSchemes("cydia").isEmpty)
    #expect(JailbreakCheck.declaredSchemes(["Cydia", "sileo", "https"]) == ["cydia", "sileo"])
  }
}
