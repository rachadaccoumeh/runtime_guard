import Foundation

#if canImport(MarketplaceKit)
  import MarketplaceKit
#endif

/// Finds how the app was installed.
///
/// Two sources on an iPhone or iPad:
/// - The provisioning profile in the app bundle. An install from the
///   store or from TestFlight has none, because the store signs the app
///   again without it. A development, ad hoc or enterprise build has
///   one, and so has a copy that a tool signed again.
/// - The answer of the system about the distributor, on iOS 17.4 and
///   later.
///
/// On a Mac the check does not ask the system about the distributor: the
/// call stops an iPhone or iPad app there. It reads the profile and the
/// file name of the store receipt.
///
/// Limits: a tool can delete the profile from a copy, and some install
/// tools need none. So a missing profile is not a clean answer. A copy
/// can also contain a receipt file.
enum InstallSourceCheck {
  private static let timeoutNanoseconds: UInt64 = 3_000_000_000

  /// The receipt file of an install from TestFlight has this name.
  private static let testReceiptName = "sandboxReceipt"
  private static let testFlightReason = "testflight"
  private static let appStoreReason = "app_store"
  private static let profileReason = "provisioning_profile"

  static func check(config: NativeConfigMessage) async -> CheckResultMessage {
    if Runtime.isSimulator { return result(.unofficialStore, .unknown, ["simulator"]) }
    let hasProfile = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") != nil
    if Runtime.isOnMac { return onMac(hasProfile: hasProfile, receiptName: storeReceiptName()) }
    return withProfileSignal(await distributorAnswer(config: config), hasProfile: hasProfile)
  }

  /// The result for an iPhone or iPad app on a Mac. A profile makes it
  /// "detected". With no profile, the receipt file tells the source. An
  /// app with no profile and no receipt gives no answer.
  static func onMac(hasProfile: Bool, receiptName: String?) -> CheckResultMessage {
    if hasProfile {
      return result(.unofficialStore, .detected, [Runtime.onMacReason, profileReason])
    }
    guard let receiptName else {
      return result(.unofficialStore, .unknown, [Runtime.onMacReason, "no_store_receipt"])
    }
    let source = receiptName == testReceiptName ? testFlightReason : appStoreReason
    return result(.unofficialStore, .clean, [Runtime.onMacReason, source])
  }

  /// The file name of the store receipt, nil when the app has no receipt
  /// file. This read shows no sign-in window.
  private static func storeReceiptName() -> String? {
    guard let url = Bundle.main.appStoreReceiptURL, FileManager.default.fileExists(atPath: url.path)
    else { return nil }
    return url.lastPathComponent
  }

  /// A profile makes the result "detected". The reasons of the distributor
  /// stay when they also report a threat.
  static func withProfileSignal(_ answer: CheckResultMessage, hasProfile: Bool) -> CheckResultMessage {
    guard hasProfile else { return answer }
    let otherReasons = answer.state == .detected ? answer.reasons : []
    return result(.unofficialStore, .detected, [profileReason] + otherReasons)
  }

  private static func distributorAnswer(config: NativeConfigMessage) async -> CheckResultMessage {
    #if canImport(MarketplaceKit)
      if #available(iOS 17.4, *) {
        return await withTimeout { await distributor(allowedMarketplaces: config.iosAllowedMarketplaces) }
          ?? result(.unofficialStore, .unknown, ["no_answer"])
      }
    #endif
    return result(.unofficialStore, .unknown, ["needs_ios_17_4"])
  }

  #if canImport(MarketplaceKit)
    @available(iOS 17.4, *)
    private static func distributor(allowedMarketplaces: [String]) async -> CheckResultMessage {
      do {
        switch try await AppDistributor.current {
        case .appStore:
          return result(.unofficialStore, .clean, [appStoreReason])
        case .testFlight:
          return result(.unofficialStore, .clean, [testFlightReason])
        case .marketplace(let identifier):
          return verdict(
            .unofficialStore,
            signals: allowedMarketplaces.contains(identifier) ? [] : ["marketplace:\(identifier)"])
        case .other:
          return result(.unofficialStore, .detected, ["other_distribution"])
        default:
          return result(.unofficialStore, .detected, ["web_or_new_distribution"])
        }
      } catch {
        return result(.unofficialStore, .unknown, ["distributor_error"])
      }
    }
  #endif

  /// The system call can stay without an answer, so it gets a time limit.
  /// The two tasks are not children of this call: a call that never
  /// returns is left behind and does not hold back the result.
  private static func withTimeout(
    _ operation: @escaping () async -> CheckResultMessage
  ) async -> CheckResultMessage? {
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
private final class FirstResult {
  private let lock = NSLock()
  private var isDone = false

  func resume(
    _ continuation: CheckedContinuation<CheckResultMessage?, Never>, with value: CheckResultMessage?
  ) {
    lock.lock()
    let isFirst = !isDone
    isDone = true
    lock.unlock()
    if isFirst { continuation.resume(returning: value) }
  }
}
