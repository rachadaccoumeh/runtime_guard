import Foundation

func result(_ threat: Threat, _ state: CheckState, _ reasons: [String] = []) -> CheckResultMessage {
  CheckResultMessage(threat: threat, state: state, reasons: reasons)
}

/// Detected when at least one signal exists, clean when none exists.
func verdict(_ threat: Threat, signals: [String]) -> CheckResultMessage {
  result(threat, signals.isEmpty ? .clean : .detected, signals)
}

/// Marks a source that was not read in a detected result. The Dart side
/// removes these entries. It needs them when the app ignores each signal:
/// the result is then unknown, not clean.
let unreadPrefix = "unread:"

/// The result for a check that reads several sources: detected when a
/// signal exists, unknown when no signal exists and a source could not be
/// read, clean when all sources were read and gave no signal.
func verdict(_ threat: Threat, signals: [String], unreadable: [String]) -> CheckResultMessage {
  if !signals.isEmpty { return result(threat, .detected, signals + unreadable.map { unreadPrefix + $0 }) }
  return unreadable.isEmpty ? result(threat, .clean) : result(threat, .unknown, unreadable)
}

/// True when something exists at the path, also for a symbolic link with
/// no target. It reads no file timestamps.
func pathExists(_ path: String) -> Bool {
  if access(path, F_OK) == 0 { return true }
  var buffer = [Int8](repeating: 0, count: Int(PATH_MAX))
  return readlink(path, &buffer, buffer.count) > 0
}

/// The path of the library that has the code at the address, or nil when
/// no loaded library has it.
func codeOwner(_ address: UnsafeRawPointer) -> String? {
  var owner = Dl_info()
  guard dladdr(address, &owner) != 0 else { return nil }
  return owner.dli_fname.map { String(cString: $0) }
}

enum Runtime {
  static var isSimulator: Bool {
    #if targetEnvironment(simulator)
      return true
    #else
      return ProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != nil
    #endif
  }

  /// The reason code of a result that an iPhone or iPad app gives on a Mac.
  static let onMacReason = "ios_app_on_mac"

  /// True for an iPhone or iPad app that runs on a Mac, also when it is built for the Mac (Catalyst).
  static var isOnMac: Bool {
    #if targetEnvironment(macCatalyst)
      return true
    #else
      if #available(iOS 14.0, *) { return ProcessInfo.processInfo.isiOSAppOnMac }
      return false
    #endif
  }
}
