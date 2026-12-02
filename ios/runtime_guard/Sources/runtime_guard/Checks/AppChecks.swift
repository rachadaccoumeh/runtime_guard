import Foundation
import MachO

/// Small checks on the app and its environment.
enum AppChecks {
  static func simulator() -> CheckResultMessage {
    verdict(.simulator, signals: Runtime.isSimulator ? ["simulator"] : [])
  }

  /// Compares the bundle identifier with the expected values.
  ///
  /// Limit: it does not verify the code signature. A server-side
  /// attestation does that.
  static func integrity(config: NativeConfigMessage) -> CheckResultMessage {
    guard !config.iosBundleIds.isEmpty else { return result(.appIntegrity, .unknown, ["not_configured"]) }
    let matches = Bundle.main.bundleIdentifier.map(config.iosBundleIds.contains) ?? false
    return verdict(.appIntegrity, signals: matches ? [] : ["bundle_identifier"])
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
