import Foundation
import LocalAuthentication
import MachO
import ObjectiveC
import Security

/// Finds a replaced security function inside this process.
///
/// A tool in the app can send the calls of a system function to its own
/// code. Then the address that this package calls is not in a system
/// library.
///
/// Limit: a tool that changes the first instructions of the function
/// leaves the address as it is, and is not found here: see ``SystemCode``.
enum SecuritySelfTest {
  /// The names of the functions whose code is not from the system.
  static func replacedFunctions(isSystemCode: (String) -> Bool = { isSystemCode($0) }) -> [String] {
    watched
      .filter { !(codeOwner($0.address).map(isSystemCode) ?? false) }
      .map(\.name)
  }

  static var watched: [(name: String, address: UnsafeRawPointer)] { functions + methods }

  /// A path alone is no proof: a host app can give its own library a false
  /// path in `/usr/lib/`. Such a library is not in the cache of the system.
  static func isSystemCode(_ path: String, isInCache: (String) -> Bool = isInSharedCache) -> Bool {
    if path.hasPrefix(HookCheck.systemUpdatePrefix) { return true }
    return HookCheck.systemPrefixes.contains(where: path.hasPrefix) && isInCache(path)
  }

  /// iOS 13 has no such question, so there the path decides.
  private static func isInSharedCache(_ path: String) -> Bool {
    if #available(iOS 14.0, *) { return _dyld_shared_cache_contains_path(path) }
    return true
  }

  /// The addresses that a call from this package uses. `dlsym` would give
  /// the original address also when the call goes to other code.
  private static var functions: [(name: String, address: UnsafeRawPointer)] {
    let readItem: @convention(c) (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = SecItemCopyMatching
    let checkTrust: @convention(c) (SecTrust, UnsafeMutablePointer<CFError?>?) -> Bool = SecTrustEvaluateWithError
    let readSystemValue:
      @convention(c) (
        UnsafeMutablePointer<Int32>?, UInt32, UnsafeMutableRawPointer?, UnsafeMutablePointer<Int>?,
        UnsafeMutableRawPointer?, Int
      ) -> Int32 = sysctl
    let fileAccess: @convention(c) (UnsafePointer<CChar>?, Int32) -> Int32 = access
    let imageCount: @convention(c) () -> UInt32 = _dyld_image_count
    let imageName: @convention(c) (UInt32) -> UnsafePointer<CChar>? = _dyld_get_image_name
    return [
      ("SecItemCopyMatching", unsafeBitCast(readItem, to: UnsafeRawPointer.self)),
      ("SecTrustEvaluateWithError", unsafeBitCast(checkTrust, to: UnsafeRawPointer.self)),
      ("sysctl", unsafeBitCast(readSystemValue, to: UnsafeRawPointer.self)),
      ("access", unsafeBitCast(fileAccess, to: UnsafeRawPointer.self)),
      ("_dyld_image_count", unsafeBitCast(imageCount, to: UnsafeRawPointer.self)),
      ("_dyld_get_image_name", unsafeBitCast(imageName, to: UnsafeRawPointer.self)),
    ]
  }

  private static var methods: [(name: String, address: UnsafeRawPointer)] {
    [
      ("canEvaluatePolicy", #selector(LAContext.canEvaluatePolicy(_:error:))),
      ("evaluatePolicy", #selector(LAContext.evaluatePolicy(_:localizedReason:reply:))),
    ].compactMap { name, selector in
      class_getInstanceMethod(LAContext.self, selector)
        .map { (name, UnsafeRawPointer(method_getImplementation($0))) }
    }
  }
}
