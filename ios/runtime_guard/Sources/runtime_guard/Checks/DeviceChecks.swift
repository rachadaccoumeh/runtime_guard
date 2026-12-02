import CryptoKit
import Foundation
import LocalAuthentication

/// Checks on the lock and the secure hardware of the device.
enum DeviceChecks {
  /// The device has no passcode. The call shows no prompt to the user.
  static func passcode() -> CheckResultMessage {
    var error: NSError?
    if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
      return result(.passcode, .clean)
    }
    let isPasscodeNotSet = error?.domain == LAError.errorDomain && error?.code == LAError.Code.passcodeNotSet.rawValue
    // Every other error says nothing about the passcode.
    return isPasscodeNotSet
      ? result(.passcode, .detected, ["no_passcode"])
      : result(.passcode, .unknown, ["passcode_state_unavailable"])
  }

  /// The device has no Secure Enclave. A simulator has none by design,
  /// so it gives no hardware result.
  static func secureHardware() -> CheckResultMessage {
    if Runtime.isSimulator { return result(.secureHardwareNotAvailable, .notSupported, ["simulator"]) }
    return verdict(.secureHardwareNotAvailable, signals: SecureEnclave.isAvailable ? [] : ["no_secure_enclave"])
  }
}
