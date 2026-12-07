import Foundation

#if canImport(MarketplaceKit)
  import MarketplaceKit
#endif

/// The answer of the system about the distributor of the app.
enum Distributor: Equatable, Sendable {
  case appStore
  case testFlight
  case marketplace(String)
  case web
  case other
  /// A kind that this package version does not know.
  case newKind
  /// The call gave an error.
  case failed
  /// The call gave no answer in the time limit.
  case noAnswer
  /// The system has no such call: before iOS 17.4, or the app runs on a Mac.
  case notAvailable

  private static let timeoutNanoseconds: UInt64 = 3_000_000_000

  /// Asks the system. It never asks on a Mac: the system does not support
  /// the call for an iPhone or iPad app there, and the call stops the app.
  static func current() async -> Distributor {
    #if canImport(MarketplaceKit)
      if #available(iOS 17.4, *), !Runtime.isOnMac {
        return await withTimeout { await answer() } ?? .noAnswer
      }
    #endif
    return .notAvailable
  }

  #if canImport(MarketplaceKit)
    @available(iOS 17.4, *)
    private static func answer() async -> Distributor {
      guard let distributor = try? await AppDistributor.current else { return .failed }
      switch distributor {
      case .appStore: return .appStore
      case .testFlight: return .testFlight
      case .marketplace(let identifier): return .marketplace(identifier)
      case .other: return .other
      default:
        if #available(iOS 17.5, *), case .web = distributor { return .web }
        return .newKind
      }
    }
  #endif

  /// The system call can stay without an answer, so it gets a time limit.
  /// The two tasks are not children of this call: a call that never
  /// returns is left behind and does not hold back the result.
  private static func withTimeout(_ operation: @escaping @Sendable () async -> Distributor) async -> Distributor? {
    let first = FirstResult()
    return await withCheckedContinuation { continuation in
      Task { first.resume(continuation, with: await operation()) }
      Task {
        try? await Task.sleep(nanoseconds: timeoutNanoseconds)
        first.resume(continuation, with: nil)
      }
    }
  }
}

/// Resumes a continuation with the first value only.
private final class FirstResult: @unchecked Sendable {
  private let lock = NSLock()
  private var isDone = false

  func resume(_ continuation: CheckedContinuation<Distributor?, Never>, with value: Distributor?) {
    lock.lock()
    let isFirst = !isDone
    isDone = true
    lock.unlock()
    if isFirst { continuation.resume(returning: value) }
  }
}

/// Reads how the app came to the device.
///
/// The order of the sources:
/// 1. The provisioning profile in the app bundle. Only a development, an
///    ad hoc or an enterprise build has one. Its content tells them apart.
/// 2. The answer of the system about the distributor, on iOS 17.4 and
///    later, not on a Mac.
/// 3. The name of the store receipt path. The system selects the path for
///    the test environment or for the store environment.
///
/// Limits: App Review runs a store build in the test environment, so the
/// receipt name can give TestFlight there. The system gives no value for
/// the tester group of TestFlight. A copy that a tool signed again has a
/// development profile.
enum InstallSourceReader {
  /// The receipt path of the test environment ends with this name.
  static let testReceiptName = "sandboxReceipt"
  static let profileSignal = "provisioning_profile"

  /// The store receipt path that the system gives to the app.
  struct Receipt: Equatable {
    let name: String
    let fileExists: Bool
  }

  /// The marks of a provisioning profile that tell the build kind.
  struct Profile: Equatable {
    var allowsDebugger = false
    var provisionsAllDevices = false
    var hasDeviceList = false
  }

  static func read() async -> InstallSourceMessage {
    if Runtime.isSimulator { return source(.development, ["simulator"]) }
    let platform = Runtime.isOnMac ? [Runtime.onMacReason] : []
    if let path = profilePath {
      return adding(platform, to: fromProfile(FileManager.default.contents(atPath: path).flatMap(profile(from:))))
    }
    let receipt = storeReceipt()
    if Runtime.isOnMac { return adding(platform, to: fromReceipt(receipt)) }
    return fromDistributor(await Distributor.current(), receipt: receipt)
  }

  /// The path of the provisioning profile, nil when the app has none.
  static var profilePath: String? { Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") }

  /// This read shows no sign-in window and starts no network request.
  static func storeReceipt() -> Receipt? {
    guard let url = Bundle.main.appStoreReceiptURL else { return nil }
    return Receipt(name: url.lastPathComponent, fileExists: FileManager.default.fileExists(atPath: url.path))
  }

  /// The profile file is a signed container with a property list inside.
  static func profile(from data: Data) -> Profile? {
    guard let start = data.range(of: Data("<?xml".utf8)),
      let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
      let content = try? PropertyListSerialization.propertyList(
        from: Data(data[start.lowerBound..<end.upperBound]), format: nil) as? [String: Any]
    else { return nil }
    let entitlements = content["Entitlements"] as? [String: Any]
    return Profile(
      allowsDebugger: entitlements?["get-task-allow"] as? Bool ?? false,
      provisionsAllDevices: content["ProvisionsAllDevices"] as? Bool ?? false,
      hasDeviceList: content["ProvisionedDevices"] is [Any])
  }

  /// The build kind of an app that has a profile. Nil is a profile that
  /// the reader cannot read.
  static func fromProfile(_ profile: Profile?) -> InstallSourceMessage {
    guard let profile else { return source(.unknown, [profileSignal, "profile_not_read"]) }
    if profile.allowsDebugger { return source(.development, [profileSignal]) }
    if profile.provisionsAllDevices { return source(.enterprise, [profileSignal]) }
    return source(profile.hasDeviceList ? .adHoc : .unknown, [profileSignal])
  }

  static func fromReceipt(_ receipt: Receipt?) -> InstallSourceMessage {
    guard let receipt else { return source(.unknown, ["no_store_receipt"]) }
    let kind: InstallSourceKind = receipt.name == testReceiptName ? .testFlight : .appStore
    return source(kind, receipt.fileExists ? ["receipt_name"] : ["receipt_name", "receipt_file_missing"])
  }

  /// With no answer of the system, the receipt name gives the source.
  static func fromDistributor(_ distributor: Distributor, receipt: Receipt?) -> InstallSourceMessage {
    switch distributor {
    case .appStore: return source(.appStore)
    case .testFlight: return source(.testFlight)
    case .marketplace(let identifier): return InstallSourceMessage(kind: .marketplace, installer: identifier, signals: [])
    case .web: return source(.web)
    case .other: return source(.unknown, ["other_distribution"])
    case .newKind: return source(.unknown, ["new_distribution"])
    case .failed: return adding(["distributor_error"], to: fromReceipt(receipt))
    case .noAnswer: return adding(["no_answer"], to: fromReceipt(receipt))
    case .notAvailable: return fromReceipt(receipt)
    }
  }

  private static func source(_ kind: InstallSourceKind, _ signals: [String] = []) -> InstallSourceMessage {
    InstallSourceMessage(kind: kind, signals: signals)
  }

  private static func adding(_ signals: [String], to message: InstallSourceMessage) -> InstallSourceMessage {
    InstallSourceMessage(kind: message.kind, installer: message.installer, signals: signals + message.signals)
  }
}
