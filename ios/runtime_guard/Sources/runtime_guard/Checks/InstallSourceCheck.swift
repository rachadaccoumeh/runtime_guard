import Foundation

#if canImport(MarketplaceKit)
  import MarketplaceKit
#endif

/// Finds how the app was installed.
///
/// Two sources:
/// - The provisioning profile in the app bundle. An install from the
///   store or from TestFlight has none, because the store signs the app
///   again without it. A development, ad hoc or enterprise build has
///   one, and so has a copy that a tool signed again.
/// - The answer of the system about the distributor, on iOS 17.4 and
///   later.
///
/// Limits: a tool can delete the profile from a copy, and some install
/// tools need none. So a missing profile is not a clean answer.
enum InstallSourceCheck {
  private static let timeoutNanoseconds: UInt64 = 3_000_000_000

  static func check(config: NativeConfigMessage) async -> CheckResultMessage {
    if Runtime.isSimulator { return result(.unofficialStore, .unknown, ["simulator"]) }
    let hasProfile = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") != nil
    return withProfileSignal(await distributorAnswer(config: config), hasProfile: hasProfile)
  }

  /// A profile makes the result "detected". The reasons of the distributor
  /// stay when they also report a threat.
  static func withProfileSignal(_ answer: CheckResultMessage, hasProfile: Bool) -> CheckResultMessage {
    guard hasProfile else { return answer }
    let otherReasons = answer.state == .detected ? answer.reasons : []
    return result(.unofficialStore, .detected, ["provisioning_profile"] + otherReasons)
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
        case .appStore, .testFlight:
          return result(.unofficialStore, .clean)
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
