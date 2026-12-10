import Foundation
import MachO

/// Signals of an instrumentation framework inside this process.
///
/// Limits: a library with a changed name passes the name check, and a
/// library inside a re-signed app bundle passes the location check.
enum HookCheck {
  private static let libraryNameParts = [
    "frida", "cynject", "cycript", "substrate", "substitute", "libhooker", "ellekit",
    "sslkillswitch", "tweakinject",
    // The libraries that 2 current jailbreaks load into each app.
    "systemhook", "roothideinit", "libblackjack",
    // Tweaks that hide a jailbreak from apps.
    "abypass", "flyjb", "vnodebypass", "hidejb",
  ]

  /// Classes of tweaks that hide a jailbreak from apps. Each name belongs
  /// to one tool, so an app class with the same name is unlikely.
  private static let hiderClassNames = ["FlyJB", "ABypass", "VnodeBypass", "HideJB", "Choicy"]

  /// Places that system libraries load from. `/private/preboot/Cryptexes/`
  /// holds system libraries on iOS 16 and later.
  private static let systemPrefixes = ["/System/", "/usr/lib/", "/private/preboot/Cryptexes/"]
  private static let developerToolsPrefix = "/Developer/"

  static func check() -> CheckResultMessage {
    let images = loadedImages()
    var signals = images.filter(hasInstrumentationName).map { "library:\(fileName($0))" }
    signals += loadedHiderClasses().map { "hider_class:\($0)" }
    // A simulator and a Mac load system libraries from other places.
    if !Runtime.isSimulator && !Runtime.isOnMac {
      let bundlePath = Bundle.main.bundlePath
      signals += images
        .filter { !isTrustedLocation($0, bundlePath: bundlePath) }
        .map { "untrusted_location:\(fileName($0))" }
    }
    return verdict(.hooks, signals: signals)
  }

  /// The hider classes that are loaded in this process. A hider can
  /// change the paths of its library, but it cannot rename its classes.
  static func loadedHiderClasses() -> [String] {
    var found = hiderClassNames.filter { NSClassFromString($0) != nil }
    // "ShadowRuleset" alone is a common name, so its method must also exist.
    if let shadow = NSClassFromString("ShadowRuleset"),
      class_getInstanceMethod(shadow, NSSelectorFromString("internalDictionary")) != nil
    {
      found.append("ShadowRuleset")
    }
    return found
  }

  static func hasInstrumentationName(_ imagePath: String) -> Bool {
    let name = fileName(imagePath).lowercased()
    return libraryNameParts.contains { name.contains($0) }
  }

  static func isTrustedLocation(_ imagePath: String, bundlePath: String) -> Bool {
    if systemPrefixes.contains(where: imagePath.hasPrefix) { return true }
    #if DEBUG
      if imagePath.hasPrefix(developerToolsPrefix) { return true }
    #endif
    // The same folder can show with or without the "/private" prefix.
    return withoutPrivatePrefix(imagePath).hasPrefix(withoutPrivatePrefix(bundlePath) + "/")
  }

  private static func withoutPrivatePrefix(_ path: String) -> String {
    path.hasPrefix("/private/var/") ? String(path.dropFirst("/private".count)) : path
  }

  private static func fileName(_ path: String) -> String {
    (path as NSString).lastPathComponent
  }

  private static func loadedImages() -> [String] {
    (0..<_dyld_image_count()).compactMap { index in
      _dyld_get_image_name(index).map { String(cString: $0) }
    }
  }
}
