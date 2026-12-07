import Foundation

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
  private static let testFlightReason = "testflight"
  private static let appStoreReason = "app_store"
  private static let profileReason = InstallSourceReader.profileSignal

  static func check(config: NativeConfigMessage) async -> CheckResultMessage {
    if Runtime.isSimulator { return result(.unofficialStore, .unknown, ["simulator"]) }
    let hasProfile = InstallSourceReader.profilePath != nil
    if Runtime.isOnMac { return onMac(hasProfile: hasProfile, receiptName: storeReceiptName()) }
    let answer = fromDistributor(await Distributor.current(), allowedMarketplaces: config.iosAllowedMarketplaces)
    return withProfileSignal(answer, hasProfile: hasProfile)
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
    let source = receiptName == InstallSourceReader.testReceiptName ? testFlightReason : appStoreReason
    return result(.unofficialStore, .clean, [Runtime.onMacReason, source])
  }

  /// The file name of the store receipt, nil when the app has no receipt
  /// file.
  private static func storeReceiptName() -> String? {
    guard let receipt = InstallSourceReader.storeReceipt(), receipt.fileExists else { return nil }
    return receipt.name
  }

  /// A profile makes the result "detected". The reasons of the distributor
  /// stay when they also report a threat.
  static func withProfileSignal(_ answer: CheckResultMessage, hasProfile: Bool) -> CheckResultMessage {
    guard hasProfile else { return answer }
    let otherReasons = answer.state == .detected ? answer.reasons : []
    return result(.unofficialStore, .detected, [profileReason] + otherReasons)
  }

  static func fromDistributor(_ distributor: Distributor, allowedMarketplaces: [String]) -> CheckResultMessage {
    switch distributor {
    case .appStore: return result(.unofficialStore, .clean, [appStoreReason])
    case .testFlight: return result(.unofficialStore, .clean, [testFlightReason])
    case .marketplace(let identifier):
      return verdict(
        .unofficialStore,
        signals: allowedMarketplaces.contains(identifier) ? [] : ["marketplace:\(identifier)"])
    case .other: return result(.unofficialStore, .detected, ["other_distribution"])
    case .web, .newKind: return result(.unofficialStore, .detected, ["web_or_new_distribution"])
    case .failed: return result(.unofficialStore, .unknown, ["distributor_error"])
    case .noAnswer: return result(.unofficialStore, .unknown, ["no_answer"])
    case .notAvailable: return result(.unofficialStore, .unknown, ["needs_ios_17_4"])
    }
  }
}
