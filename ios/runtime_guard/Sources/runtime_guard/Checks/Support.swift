import Foundation

func result(_ threat: Threat, _ state: CheckState, _ reasons: [String] = []) -> CheckResultMessage {
  CheckResultMessage(threat: threat, state: state, reasons: reasons)
}

/// Detected when at least one signal exists, clean when none exists.
func verdict(_ threat: Threat, signals: [String]) -> CheckResultMessage {
  result(threat, signals.isEmpty ? .clean : .detected, signals)
}

/// True when something exists at the path, also for a symbolic link with
/// no target. It reads no file timestamps.
func pathExists(_ path: String) -> Bool {
  if access(path, F_OK) == 0 { return true }
  var buffer = [Int8](repeating: 0, count: Int(PATH_MAX))
  return readlink(path, &buffer, buffer.count) > 0
}

enum Runtime {
  static var isSimulator: Bool {
    #if targetEnvironment(simulator)
      return true
    #else
      return ProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != nil
    #endif
  }

  /// True for an iPhone or iPad app that runs on a Mac.
  static var isOnMac: Bool {
    if #available(iOS 14.0, *) { return ProcessInfo.processInfo.isiOSAppOnMac }
    return false
  }
}
