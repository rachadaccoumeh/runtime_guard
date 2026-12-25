import Foundation
import UIKit

/// Jailbreak signals. Each signal gives "detected". The Dart side decides
/// if a weak signal alone (a URL scheme, the rootless link) counts as a
/// threat.
///
/// Limit: a jailbreak that hides its files from the app can leave no
/// signal. A server-side attestation is the reliable check.
enum JailbreakCheck {
  private static let rootfulPaths = [
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib", "/bin/bash", "/usr/sbin/sshd",
    "/etc/apt", "/private/var/lib/apt", "/private/var/lib/cydia", "/usr/sbin/frida-server",
    "/.installed_unc0ver", "/.bootstrapped_electra", "/var/binpack",
    "/usr/lib/TweakInject", "/usr/lib/ellekit",
  ]

  /// Files of a rootless jailbreak below its `/var/jb` link.
  private static let rootlessPaths = [
    "/var/jb/usr/bin/apt", "/var/jb/usr/lib/TweakInject", "/var/jb/Library/MobileSubstrate",
    "/var/jb/usr/sbin/frida-server", "/var/jb/Applications/Sileo.app", "/var/jb/basebin",
    "/var/jb/.installed_dopamine", "/var/jb/usr/libexec/ellekit", "/var/jb/usr/bin/ssh",
  ]

  private static let rootlessLink = "/var/jb"
  private static let prebootDirectory = "/private/preboot"

  /// RootHide uses a link with a random name, `.jbroot-<hex>`, in place of
  /// `/var/jb`. Not tested on a device: the folder can be closed to apps.
  private static let rootHideLinkFolders = ["/var", "/var/containers/Bundle/Application"]

  /// Each scheme must be in `LSApplicationQueriesSchemes` of the app, or
  /// the system answers "no" for it. A scheme is a weak signal: any app
  /// can register it.
  private static let urlSchemes = ["cydia", "undecimus", "sileo", "zbra", "filza", "dopamine", "palera1n"]

  static func check() async -> CheckResultMessage {
    // The host file system of a simulator or a Mac has these paths.
    if Runtime.isSimulator { return result(.privilegedAccess, .notSupported, ["simulator"]) }
    if Runtime.isOnMac { return result(.privilegedAccess, .notSupported, [Runtime.onMacReason]) }

    var signals: [String] = []
    signals += (rootfulPaths + rootlessPaths).filter(pathExists).map { "path:\($0)" }
    if hasPrebootBootstrap() { signals.append("preboot_bootstrap") }
    if hasRootHideLink() { signals.append("roothide_link") }
    signals += HookCheck.loadedHiderClasses().map { "hider_class:\($0)" }
    if canWriteOutsideSandbox() { signals.append("sandbox_write") }
    let schemes = declaredSchemes(Bundle.main.object(forInfoDictionaryKey: "LSApplicationQueriesSchemes"))
    if !schemes.isEmpty { signals += await openable(schemes).map { "url_scheme:\($0)" } }
    // The link can stay after a jailbreak is removed.
    if pathExists(rootlessLink) { signals.append("rootless_link") }
    return verdict(.privilegedAccess, signals: signals)
  }

  /// A rootless bootstrap is in `/private/preboot/<hash>/jb-<random>/procursus`.
  private static func hasPrebootBootstrap() -> Bool {
    let files = FileManager.default
    guard let volumes = try? files.contentsOfDirectory(atPath: prebootDirectory) else { return false }
    return volumes.contains { volume in
      let entries = (try? files.contentsOfDirectory(atPath: "\(prebootDirectory)/\(volume)")) ?? []
      return entries.contains { isBootstrapEntry($0) }
    }
  }

  private static func hasRootHideLink() -> Bool {
    rootHideLinkFolders.contains { folder in
      let entries = (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
      return entries.contains { $0.hasPrefix(".jbroot-") }
    }
  }

  static func isBootstrapEntry(_ name: String) -> Bool {
    name.hasPrefix("jb-") || name == "procursus"
  }

  private static func canWriteOutsideSandbox() -> Bool {
    let probe = "/private/runtime_guard_probe_\(UUID().uuidString)"
    guard (try? "probe".write(toFile: probe, atomically: true, encoding: .utf8)) != nil else {
      return false
    }
    try? FileManager.default.removeItem(atPath: probe)
    return true
  }

  /// The schemes that the app declares. For another one the system always
  /// answers "no", so the question only costs time on the main thread.
  static func declaredSchemes(_ declaration: Any?) -> [String] {
    let declared = Set((declaration as? [String] ?? []).map { $0.lowercased() })
    return urlSchemes.filter(declared.contains)
  }

  @MainActor
  private static func openable(_ schemes: [String]) -> [String] {
    schemes.filter { scheme in
      URL(string: "\(scheme)://").map(UIApplication.shared.canOpenURL) ?? false
    }
  }
}
