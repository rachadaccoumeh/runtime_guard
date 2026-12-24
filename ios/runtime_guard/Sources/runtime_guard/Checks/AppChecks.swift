import Foundation
import MachO

/// Small checks on the app and its environment.
enum AppChecks {
  static func simulator() -> CheckResultMessage {
    verdict(.simulator, signals: Runtime.isSimulator ? ["simulator"] : [])
  }

  /// Compares the bundle identifier and the Team ID with the expected
  /// values. Each one is compared only when the configuration gives it.
  ///
  /// Limit: it does not verify the code signature. A server-side
  /// attestation does that.
  static func integrity(
    config: NativeConfigMessage, readPrefix: () -> String? = AppIdentity.appIdentifierPrefix
  ) -> CheckResultMessage {
    guard !config.iosBundleIds.isEmpty || !config.iosTeamIds.isEmpty else {
      return result(.appIntegrity, .unknown, ["not_configured"])
    }
    var signals: [String] = []
    var unreadable: [String] = []
    if !config.iosBundleIds.isEmpty {
      let matches = Bundle.main.bundleIdentifier.map(config.iosBundleIds.contains) ?? false
      if !matches { signals.append("bundle_identifier") }
    }
    if !config.iosTeamIds.isEmpty {
      // A wrong value in the configuration must not report every user as a threat.
      if !config.iosTeamIds.allSatisfy(AppIdentity.isAppIdentifierPrefix) {
        unreadable.append("bad_team_id_configuration")
      } else if let prefix = readPrefix() {
        if !config.iosTeamIds.contains(prefix) { signals.append("team_identifier") }
      } else {
        unreadable.append("team_identifier_unavailable")
      }
    }
    return verdict(.appIntegrity, signals: signals, unreadable: unreadable)
  }

  /// Finds a test bundle inside this process.
  ///
  /// Limit: a UI test that drives the app from a separate process leaves
  /// no signal.
  static func automation() -> CheckResultMessage {
    var signals: [String] = []
    if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
      signals.append("test_configuration")
    }
    let hasTestLibrary = (0..<_dyld_image_count()).contains { index in
      guard let name = _dyld_get_image_name(index).map({ String(cString: $0) }) else { return false }
      return name.contains("XCTest.framework") || name.contains("XCUIAutomation")
    }
    if hasTestLibrary { signals.append("test_library") }
    return verdict(.automation, signals: signals)
  }
}
