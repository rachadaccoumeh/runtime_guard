import Foundation

/// Asks the kernel if a debugger traces this process.
///
/// Limit: a hook on `sysctl` hides the debugger.
enum DebugCheck {
  static func check() -> CheckResultMessage {
    // A failed read is not "no debugger".
    guard let traced = isTraced() else {
      return result(.debug, .unknown, ["process_info_unavailable"])
    }
    return verdict(.debug, signals: traced ? ["traced"] : [])
  }

  /// Tells iOS to refuse a debugger for this run of the app.
  ///
  /// Limit: a hook on `ptrace` removes the block.
  static func denyAttach() {
    #if !targetEnvironment(simulator)
    // With a debugger attached, the call ends the app. Let `debug` report it.
    guard isTraced() == false else { return }
    // `ptrace` is not in the iOS SDK headers, so find it at run time.
    typealias Ptrace = @convention(c) (CInt, pid_t, UnsafeMutableRawPointer?, CInt) -> CInt
    let allImages = UnsafeMutableRawPointer(bitPattern: -2)  // RTLD_DEFAULT
    guard let symbol = dlsym(allImages, "ptrace") else { return }
    let denyAttach: CInt = 31  // PT_DENY_ATTACH
    _ = unsafeBitCast(symbol, to: Ptrace.self)(denyAttach, 0, nil, 0)
    #endif
  }

  /// Nil when the kernel gives no answer.
  private static func isTraced() -> Bool? {
    var info = kinfo_proc()
    var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    var size = MemoryLayout<kinfo_proc>.stride
    guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0 else { return nil }
    return (info.kp_proc.p_flag & P_TRACED) != 0
  }
}
