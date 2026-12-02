import Foundation

/// Asks the kernel if a debugger traces this process.
///
/// Limit: a hook on `sysctl` hides the debugger.
enum DebugCheck {
  static func check() -> CheckResultMessage {
    var info = kinfo_proc()
    var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    var size = MemoryLayout<kinfo_proc>.stride
    // A failed read is not "no debugger".
    guard sysctl(&name, UInt32(name.count), &info, &size, nil, 0) == 0 else {
      return result(.debug, .unknown, ["process_info_unavailable"])
    }
    let traced = (info.kp_proc.p_flag & P_TRACED) != 0
    return verdict(.debug, signals: traced ? ["traced"] : [])
  }
}
