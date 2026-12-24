import CoreLocation
import Darwin
import Foundation

/// Finds changed code of a system function inside this process.
///
/// All apps share the code pages of the system libraries. A hook engine
/// that writes its jump into a function gets a private copy of that page,
/// and the kernel tells an app which of its pages are such copies. The sign
/// does not depend on the name of a tool. ``SecuritySelfTest`` finds the
/// other kind of hook, where the call goes to an other address.
///
/// Limits: a debugger with a breakpoint in the function makes such a copy
/// too. A tool that also changes the answer of the kernel call is not found.
/// A file that is mapped over the code page is not found. Only the watched
/// functions are tested.
enum SystemCode {
  /// The names of the watched functions whose code page is a private copy.
  static func changedFunctions() -> [String] {
    changed(in: watched.map { ($0.name, isPrivateCopy($0.address)) })
  }

  /// When each function looks changed, this system keeps its code in an
  /// other way, and the answers say nothing about a tool.
  static func changed(in answers: [(name: String, isPrivateCopy: Bool?)]) -> [String] {
    let known = answers.filter { $0.isPrivateCopy != nil }
    let copies = known.filter { $0.isPrivateCopy == true }
    return copies.count == known.count ? [] : copies.map(\.name)
  }

  /// True when no file is behind the page of the code, or when the kernel
  /// counts pages in it that were shared and are private now. Nil when the
  /// kernel gives no answer.
  static func isPrivateCopy(_ code: UnsafeRawPointer) -> Bool? {
    let wanted = vm_address_t(UInt(bitPattern: code))
    var start = wanted
    var size: vm_size_t = 0
    // The system libraries are in a map of their own inside the map of the process.
    var depth = natural_t.max
    var info = vm_region_submap_info_data_64_t()
    var count = mach_msg_type_number_t(
      MemoryLayout<vm_region_submap_info_data_64_t>.size / MemoryLayout<natural_t>.size)
    let status = withUnsafeMutablePointer(to: &info) { pointer in
      pointer.withMemoryRebound(to: Int32.self, capacity: Int(count)) {
        vm_region_recurse_64(mach_task_self_, &start, &size, &depth, $0, &count)
      }
    }
    // For an address with no memory, the kernel gives the next region.
    guard status == KERN_SUCCESS, start <= wanted else { return nil }
    return info.external_pager == 0 || info.pages_shared_now_private > 0
  }

  private static var watched: [(name: String, address: UnsafeRawPointer)] {
    let environment: @convention(c) (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? = getenv
    let findSymbol: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> UnsafeMutableRawPointer? = dlsym
    let findOwner: @convention(c) (UnsafeRawPointer?, UnsafeMutablePointer<Dl_info>?) -> Int32 = dladdr
    return SecuritySelfTest.watched + LocationSelfTest.watched + [
      ("getenv", unsafeBitCast(environment, to: UnsafeRawPointer.self)),
      ("dlsym", unsafeBitCast(findSymbol, to: UnsafeRawPointer.self)),
      ("dladdr", unsafeBitCast(findOwner, to: UnsafeRawPointer.self)),
    ]
  }
}
