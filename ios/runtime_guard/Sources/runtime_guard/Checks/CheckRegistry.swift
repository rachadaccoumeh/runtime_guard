import Foundation

/// Maps each threat to its check.
enum CheckRegistry {
  /// Threats that only a live listener or a server can report.
  private static let unsupportedReasons: [Threat: String] = [
    .screenshot: "live_event_only",
    .screenRecording: "live_event_only",
    .bootloader: "server_side_only",
  ]

  static func run(_ threat: Threat, config: NativeConfigMessage) async -> CheckResultMessage {
    switch threat {
    case .privilegedAccess: return await JailbreakCheck.check()
    case .hooks: return HookCheck.check()
    case .debug: return DebugCheck.check()
    case .devMode: return DeveloperImageCheck.check()
    case .simulator: return AppChecks.simulator()
    case .appIntegrity: return AppChecks.integrity(config: config)
    case .unofficialStore: return await InstallSourceCheck.check(config: config)
    case .deviceBinding: return DeviceBindingCheck.check()
    case .secureHardwareNotAvailable: return DeviceChecks.secureHardware()
    case .passcode: return DeviceChecks.passcode()
    case .appReinstalled: return await DeviceIdCheck.check()
    case .locationSpoofing: return await LocationCheck.check(isAccessoryThreat: config.iosAccessoryLocationIsThreat)
    case .systemVPN: return NetworkCheck.vpn()
    case .proxy: return NetworkCheck.proxy()
    case .unsecureWifi: return await NetworkCheck.wifi()
    case .timeSpoofing: return TimeCheck.check(config: config)
    case .automation: return AppChecks.automation()
    case .multiInstance: return MultiInstanceCheck.check()
    default: return result(threat, .notSupported, [unsupportedReasons[threat] ?? "not_available"])
    }
  }
}
