import Foundation
import MachO

/// Signals of an instrumentation framework inside this process.
///
/// Limits: a library with a changed name passes the name check, and a
/// library that a tool puts into a framework folder of a re-signed app
/// passes the location checks.
enum HookCheck {
  /// Names that belong to one tool. They count in each place of a file name.
  private static let libraryNameParts = [
    "frida-agent", "frida-gadget", "fridaagent", "fridagadget", "cynject", "cycript",
    "cydiasubstrate", "mobilesubstrate", "libsubstrate", "libsubstitute", "libhooker",
    "sslkillswitch", "tweakinject",
    // A library that a current jailbreak loads into each app.
    "roothideinit", "libblackjack",
    // Tweaks that hide a jailbreak from apps.
    "flyjb", "vnodebypass",
  ]

  /// Names that are also a part of normal words ("Friday", "DataBypass").
  /// They count only at the start of a file name.
  private static let libraryNameStarts = [
    "frida-", "frida_", "frida.", "libfrida", "ellekit", "libellekit", "systemhook.",
    "substrateloader", "substrateinserter", "substratebootstrap",
    "substitute-", "abypass", "hidejb",
  ]

  /// Classes of tweaks that hide a jailbreak from apps. Each name belongs
  /// to one tool, so an app class with the same name is unlikely.
  private static let hiderClassNames = ["FlyJB", "ABypass", "VnodeBypass", "HideJB", "Choicy"]

  /// Places that system libraries load from. `/private/preboot/Cryptexes/`
  /// holds system libraries on iOS 16 and later.
  static let systemPrefixes = ["/System/", "/usr/lib/", systemUpdatePrefix]
  static let systemUpdatePrefix = "/private/preboot/Cryptexes/"
  private static let developerToolsPrefix = "/Developer/"

  /// Folders that a jailbreak makes inside a folder of the system.
  private static let tweakPrefixes = ["/usr/lib/TweakInject/", "/usr/lib/ellekit/"]

  /// Libraries that Xcode puts next to the frameworks: Swift for old iOS
  /// versions, the sanitizers, the tests and the preview.
  private static let xcodeLibraryStarts = ["libswift", "libclang_rt.", "libxctest", "lib_testing", "__preview."]
  private static let debugLibraryEnd = ".debug.dylib"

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
      signals += images
        .filter { isLooseLibrary($0, bundlePath: bundlePath) }
        .map { "loose_library:\(fileName($0))" }
      // The debug tools of Xcode also replace functions of the system.
      #if !DEBUG
        signals += SecuritySelfTest.replacedFunctions().map { "security_function_replaced:\($0)" }
        signals += SystemCode.changedFunctions().map { "system_code_changed:\($0)" }
      #endif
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
    // Some tweaks put a sign before the name to load first.
    let start = name.drop { !$0.isLetter }
    return libraryNameParts.contains { name.contains($0) } || libraryNameStarts.contains { start.hasPrefix($0) }
  }

  static func isTrustedLocation(_ imagePath: String, bundlePath: String) -> Bool {
    if tweakPrefixes.contains(where: imagePath.hasPrefix) { return false }
    if systemPrefixes.contains(where: imagePath.hasPrefix) { return true }
    #if DEBUG
      if imagePath.hasPrefix(developerToolsPrefix) { return true }
    #endif
    return isInBundle(imagePath, bundlePath: bundlePath)
  }

  /// True for a library of the app that is not in a framework. The App
  /// Store refuses an app with such a file, and Flutter packs the libraries
  /// of plugins as frameworks. A tool that changes an app adds one.
  static func isLooseLibrary(_ imagePath: String, bundlePath: String) -> Bool {
    let name = fileName(imagePath).lowercased()
    return isInBundle(imagePath, bundlePath: bundlePath) && name.hasSuffix(".dylib")
      && !imagePath.contains(".framework/") && !name.hasSuffix(debugLibraryEnd)
      && !xcodeLibraryStarts.contains(where: name.hasPrefix)
  }

  /// The same folder can show with or without the "/private" prefix.
  private static func isInBundle(_ imagePath: String, bundlePath: String) -> Bool {
    withoutPrivatePrefix(imagePath).hasPrefix(withoutPrivatePrefix(bundlePath) + "/")
  }

  static func withoutPrivatePrefix(_ path: String) -> String {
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
