import Foundation

#if canImport(MarketplaceKit)
  import MarketplaceKit
#endif

/// Finds how the app was installed.
///
/// Limit: the system gives an answer only on iOS 17.4 and later.
enum InstallSourceCheck {
  private static let timeoutNanoseconds: UInt64 = 3_000_000_000

  static func check(config: NativeConfigMessage) async -> CheckResultMessage {
    if Runtime.isSimulator { return result(.unofficialStore, .unknown, ["simulator"]) }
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
  private static func withTimeout(
    _ operation: @escaping () async -> CheckResultMessage
  ) async -> CheckResultMessage? {
    await withTaskGroup(of: CheckResultMessage?.self) { group in
      group.addTask { await operation() }
      group.addTask {
        try? await Task.sleep(nanoseconds: timeoutNanoseconds)
        return nil
      }
      let first = await group.next() ?? nil
      group.cancelAll()
      return first
    }
  }
}
